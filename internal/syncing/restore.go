package syncing

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"syncwarden/internal/backup"
	"syncwarden/internal/vault"
)

var ErrRestoreChanged = errors.New("The archive or destination changed. Preview the restore again.")

type RestorePreview struct {
	Items, Folders, Attachments, Passkeys, Existing int
	Review                                          []string
	Stamp                                           string
}

// RestoreArchive previews when expected is empty. A confirmed restore only
// applies a matching plan and never writes to existing destination items.
func (s *Synchronizer) RestoreArchive(ctx context.Context, archive *os.File, target, expected string) (preview RestorePreview, report Report, err error) {
	defer func() {
		if archive != nil {
			archive.Close()
		}
	}()
	started := time.Now()
	report = Report{Status: "error", Stage: "archive", DryRun: expected == "", Started: started.UTC(), ExitCode: 1}
	defer func() {
		report.Finished = time.Now().UTC()
		report.Duration = time.Since(started).Seconds()
		if err == nil {
			report.Status, report.ExitCode, report.Stage = "success", 0, "done"
		}
	}()
	index := slices.Index(EndpointRoles(s.Config), target)
	if index < 0 {
		return preview, report, errors.New("Choose a configured destination vault.")
	}
	report.RestoreTarget = s.Config.Endpoints[index].Name
	report.Stage = "lock"
	release, err := lock(s.Config.Sync.StateDir)
	if err != nil {
		return preview, report, err
	}
	defer release()

	report.Stage = "archive"
	source, err := backup.ReadFile(archive, s.Config.Backup.Password)
	archive = nil
	if err != nil {
		return preview, report, errors.New("Could not decrypt and verify the archive with the configured backup password.")
	}
	if err := vault.Validate(source); err != nil {
		return preview, report, err
	}
	staging, err := s.Config.Sync.MakeTempDir("restore-")
	if err != nil {
		return preview, report, err
	}
	defer os.RemoveAll(staging)
	files, err := backup.StageAttachments(source, filepath.Join(staging, "attachments"))
	if err != nil {
		return preview, report, err
	}
	report.Stage = "destination_login"
	client := s.Factory(s.Config.Endpoints[index].Account, s.Config.Sync.EndpointDir(target), s.Config.Sync)
	defer client.Close()
	if err := client.Login(ctx); err != nil {
		return preview, report, err
	}
	report.Stage = "destination_snapshot"
	destination, err := client.Snapshot(ctx)
	if err != nil {
		return preview, report, err
	}
	if err := vault.Validate(destination); err != nil {
		return preview, report, err
	}

	report.Stage = "plan"
	plan, preview, err := buildRestorePlan(source, destination)
	if err != nil || expected == "" {
		return preview, report, err
	}
	if preview.Stamp != expected {
		return preview, report, ErrRestoreChanged
	}
	if err := ctx.Err(); err != nil {
		return preview, report, err
	}

	work := endpointPlan{plan: plan, origins: make(map[string]itemOrigin, len(plan.Items))}
	for _, item := range plan.Items {
		work.origins[item.SourceID] = itemOrigin{endpoint: 1, id: item.SourceID}
	}
	stageAttachment := func(origin itemOrigin, attachmentID string) (string, error) {
		path := files[vault.FileKey{ItemID: origin.id, AttachmentID: attachmentID}]
		if path == "" {
			return "", errors.New("attachment was not staged from the archive")
		}
		return path, nil
	}
	err = applyPlan(ctx, 0, work, client, destination, []string{target, ""}, staging, stageAttachment, nil,
		&report, func(stage string) { report.Stage = stage }, func() {})
	return preview, report, err
}

func buildRestorePlan(source, destination vault.Vault) (vault.Plan, RestorePreview, error) {
	type itemKey struct {
		kind int
		name string
	}
	key := func(item vault.Object) itemKey {
		kind, _ := vault.Integer(item["type"])
		return itemKey{kind, strings.ToLower(strings.TrimSpace(vault.Text(item["name"])))}
	}
	find := map[itemKey][]vault.Object{}
	ids, credentials := map[string]bool{}, map[string]bool{}
	for _, item := range destination.Items {
		ids[vault.Text(item["id"])] = true
		find[key(item)] = append(find[key(item)], item)
		keys, err := vault.Credentials(item)
		if err != nil {
			return vault.Plan{}, RestorePreview{}, err
		}
		for _, credential := range keys {
			credentials[vault.Text(vault.Obj(credential)["credentialId"])] = true
		}
	}

	preview := RestorePreview{}
	selected := vault.Vault{Items: []vault.Object{}, Folders: []vault.Folder{}}
	folders := map[string]bool{}
	sourceFolders, destinationFolders := vault.FolderNames(source), vault.FolderNames(destination)
	for _, item := range source.Items {
		if !vault.Personal(item) {
			continue
		}
		sameName := find[key(item)]
		present := false
		for _, existing := range sameName {
			equal, err := restoreItemMatches(item, existing, sourceFolders, destinationFolders)
			if err != nil {
				return vault.Plan{}, preview, err
			}
			if equal {
				present = true
				break
			}
		}
		if present {
			preview.Existing++
			continue
		}
		conflict := ids[vault.Text(item["id"])] || len(sameName) > 0
		keys, err := vault.Credentials(item)
		if err != nil {
			return vault.Plan{}, preview, err
		}
		for _, credential := range keys {
			id := vault.Text(vault.Obj(credential)["credentialId"])
			conflict = conflict || id != "" && credentials[id]
		}
		if conflict {
			preview.Review = append(preview.Review, vault.Text(item["name"]))
			continue
		}
		selected.Items = append(selected.Items, item)
		folders[vault.Text(item["folderId"])] = true
	}
	for _, folder := range source.Folders {
		if folders[folder.ID] {
			selected.Folders = append(selected.Folders, folder)
		}
	}
	plan, err := vault.BuildPlan(selected, vault.Vault{Items: []vault.Object{}, Folders: destination.Folders}, 0)
	if err != nil {
		return plan, preview, err
	}
	preview.Items, preview.Folders = len(plan.Items), len(plan.Folders)
	preview.Attachments, preview.Passkeys = len(plan.Attachments), plan.Passkeys
	preview.Existing += plan.Skipped
	hash := sha256.New()
	encoder := json.NewEncoder(hash)
	if err := encoder.Encode(struct {
		Plan    vault.Plan
		Source  []vault.Object
		Preview RestorePreview
	}{plan, selected.Items, preview}); err != nil {
		return plan, preview, fmt.Errorf("prepare restore preview: %w", err)
	}
	preview.Stamp = hex.EncodeToString(hash.Sum(nil))
	return plan, preview, nil
}

func restoreItemMatches(a, b vault.Object, sourceFolders, destinationFolders map[string]string) (bool, error) {
	// Existing items with attachments need review because the destination snapshot
	// does not verify their attachment bytes.
	if a["attachments"] != nil || b["attachments"] != nil {
		aFiles, err := vault.Attachments(a)
		if err != nil {
			return false, err
		}
		bFiles, err := vault.Attachments(b)
		if err != nil || len(aFiles)+len(bFiles) > 0 {
			return false, err
		}
	}
	aHash, err := vault.Fingerprint(a, sourceFolders)
	if err != nil {
		return false, err
	}
	bHash, err := vault.Fingerprint(b, destinationFolders)
	return aHash == bHash, err
}
