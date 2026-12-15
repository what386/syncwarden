// Package syncing coordinates additive CLI operations, backups, and revision watching.
package syncing

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"syncwarden/internal/backup"
	"syncwarden/internal/storage"
	"syncwarden/internal/vault"
)

type Report struct {
	Status             string              `json:"status"`
	Stage              string              `json:"stage"`
	DryRun             bool                `json:"dry_run"`
	BackupOnly         bool                `json:"backup_only"`
	Started            time.Time           `json:"started"`
	Finished           time.Time           `json:"finished"`
	Duration           float64             `json:"duration_seconds"`
	ExitCode           int                 `json:"exit_code"`
	AddedItems         int                 `json:"added_items"`
	UpdatedItems       int                 `json:"updated_items"`
	PlannedUpdates     int                 `json:"planned_updates"`
	PlannedTrash       int                 `json:"planned_trash"`
	TrashedItems       int                 `json:"trashed_items"`
	Conflicts          []EditConflict      `json:"conflicts,omitempty"`
	LinksChecked       bool                `json:"links_checked,omitempty"`
	AddedFolders       int                 `json:"added_folders"`
	AddedAttachments   int                 `json:"added_attachments"`
	AddedPasskeys      int                 `json:"added_passkeys"`
	PlannedItems       int                 `json:"planned_items"`
	PlannedFolders     int                 `json:"planned_folders"`
	PlannedAttachments int                 `json:"planned_attachments"`
	PlannedPasskeys    int                 `json:"planned_passkeys"`
	Skipped            int                 `json:"skipped_items"`
	Limited            int                 `json:"limited_items"`
	RecoveredErrors    int                 `json:"recovered_errors,omitempty"`
	BackupCreated      bool                `json:"backup_created"`
	Pruned             int                 `json:"pruned_backups"`
	Policy             map[string]any      `json:"backup_policy"`
	Error              string              `json:"error,omitempty"`
	RestoreTarget      string              `json:"restore_target,omitempty"`
	BackupPaths        map[string]string   `json:"backup_paths,omitempty"`
	Actions            []vault.Action      `json:"actions,omitempty"`
	EndpointResults    []EndpointResult    `json:"endpoint_results,omitempty"`
	Inventories        []Inventory         `json:"inventories,omitempty"`
	Directions         []TransferDirection `json:"directions,omitempty"`
}

// TransferDirection counts verified item writes between two endpoint roles.
type TransferDirection struct {
	From, To string
	Items    int
}

func (r *Report) recordTransfer(from, to string) {
	for i := range r.Directions {
		if r.Directions[i].From == from && r.Directions[i].To == to {
			r.Directions[i].Items++
			return
		}
	}
	r.Directions = append(r.Directions, TransferDirection{From: from, To: to, Items: 1})
}

// Inventory measures the personal item snapshot read near the start of a run.
type Inventory struct {
	Role   string
	Items  int
	ReadAt time.Time
}

// EndpointResult records verified incoming transfers during a destination pass.
type EndpointResult struct {
	Role        string `json:"role"`
	Items       int    `json:"items"`
	Folders     int    `json:"folders"`
	Attachments int    `json:"attachments"`
	Passkeys    int    `json:"passkeys"`
	Updates     int    `json:"updates"`
	Trashed     int    `json:"trashed,omitempty"`
	Failed      bool   `json:"failed,omitempty"`
}

func (result EndpointResult) HasChanges() bool {
	return result.HasTransfers() || result.Trashed > 0
}

func (result EndpointResult) HasTransfers() bool {
	return result.Items+result.Folders+result.Attachments+result.Passkeys+result.Updates > 0
}

type Factory func(storage.Account, string, storage.Sync) vault.Client
type Synchronizer struct {
	Config     storage.Config
	Factory    Factory
	Now        func() time.Time
	Log        *log.Logger
	OnProgress func(SyncProgress)
}

func NewSynchronizer(c storage.Config, logger *log.Logger) *Synchronizer {
	return &Synchronizer{
		Config: c, Now: time.Now, Log: logger,
		Factory: func(a storage.Account, dir string, s storage.Sync) vault.Client { return vault.NewCLI(a, dir, s) },
	}
}
func Identity(c storage.Config) string {
	roles := EndpointRoles(c)
	slices.Sort(roles)
	data, _ := json.Marshal(roles)
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:])
}
func lock(directory string) (func(), error) {
	if err := os.MkdirAll(directory, 0700); err != nil {
		return nil, fmt.Errorf("create state directory %q: %w", directory, err)
	}
	file, err := os.OpenFile(filepath.Join(directory, "sync.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, fmt.Errorf("open sync lock in %q: %w", directory, err)
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		file.Close()
		return nil, errors.New("another Syncwarden run is already active")
	}
	return func() { file.Close() }, nil
}
func (s *Synchronizer) BackupDue() bool {
	return backup.Due(s.Config.Backup.Directory, s.Config.Sync.BackupMetadataDir(), Identity(s.Config), s.Config.Backup, s.Now(), EndpointRoles(s.Config)...)
}

type runOptions struct {
	dryRun, backupOnly, forceBackup, previewOnly bool
	inspectConflicts                             bool
	resolve                                      *ConflictChoice
}

func (s *Synchronizer) Do(ctx context.Context, dryRun, backupOnly bool) (Report, error) {
	return s.run(ctx, runOptions{dryRun: dryRun, backupOnly: backupOnly})
}

// Preview computes a one-time sync plan without writing a run report.
func (s *Synchronizer) Preview(ctx context.Context) (Report, error) {
	return s.run(ctx, runOptions{dryRun: true, previewOnly: true})
}

func (s *Synchronizer) InspectConflicts(ctx context.Context) (Report, error) {
	return s.run(ctx, runOptions{dryRun: true, previewOnly: true, inspectConflicts: true})
}

func (s *Synchronizer) ResolveConflict(ctx context.Context, choice ConflictChoice) (Report, error) {
	return s.run(ctx, runOptions{resolve: &choice})
}

// Capture creates fresh encrypted snapshots without copying vault items.
func (s *Synchronizer) Capture(ctx context.Context) (Report, error) {
	if !s.Config.Backup.Enabled() {
		return Report{}, errors.New("backups are disabled")
	}
	return s.run(ctx, runOptions{backupOnly: true, forceBackup: true})
}

func (s *Synchronizer) run(ctx context.Context, options runOptions) (report Report, err error) {
	cfg := s.Config
	metadata := cfg.Sync.MetadataDir()
	backupMetadata := cfg.Sync.BackupMetadataDir()
	dryRun, backupOnly := options.dryRun, options.backupOnly
	manageBackups := cfg.Backup.Enabled() && !options.previewOnly
	if options.resolve != nil && !cfg.Sync.PropagateEdits || options.inspectConflicts && !cfg.Sync.PropagateEdits && !cfg.Sync.PropagateDeletions {
		return Report{}, errors.New("enable linked item propagation first")
	}
	endpoints := cfg.Endpoints
	if len(endpoints) < 2 {
		return Report{}, errors.New("at least two endpoints are required")
	}
	roles := EndpointRoles(cfg)
	identity := Identity(cfg)
	release, err := lock(cfg.Sync.StateDir)
	if err != nil {
		return Report{Status: "error", Stage: "lock", ExitCode: 1, Error: err.Error()}, err
	}
	defer release()
	started := time.Now()
	report = Report{Status: "error", Stage: "login", DryRun: dryRun, BackupOnly: backupOnly, Started: s.Now().UTC(), ExitCode: 1, Policy: map[string]any{"enabled": cfg.Backup.Enabled(), "cadence": cfg.Backup.Cadence(), "retention": cfg.Backup.Rules}}
	expectCapture := manageBackups && (options.forceBackup || s.BackupDue())
	captureResult := backup.CaptureResult{}
	recordMetric := func(metricErr error) {
		if metricErr != nil && s.Log != nil {
			s.Log.Printf("Could not record backup history: %v", metricErr)
		}
	}
	if manageBackups {
		recordMetric(backup.MeasureStorage(cfg.Backup.Directory, backupMetadata, report.Started, 0))
		defer func() {
			at := s.Now().UTC()
			if expectCapture && !report.BackupCreated {
				captureResult.At = at
				for _, role := range roles {
					if !slices.Contains(captureResult.Saved, role) {
						captureResult.Failed = append(captureResult.Failed, role)
					}
				}
				recordMetric(backup.RecordCapture(backupMetadata, captureResult))
			}
			recordMetric(backup.MeasureStorage(cfg.Backup.Directory, backupMetadata, at, report.Pruned))
		}()
	}
	defer func() {
		if err != nil {
			stage := strings.ReplaceAll(strings.ReplaceAll(report.Stage, "snapshot", "inventory"), "_", " ")
			err = fmt.Errorf("%s: %w", stage, err)
			report.Error = err.Error()
		}
		report.Finished = s.Now().UTC()
		report.Duration = time.Since(started).Seconds()
		if report.Status == "success" {
			report.ExitCode = 0
		}
		if !options.previewOnly {
			data, _ := json.MarshalIndent(report, "", "  ")
			if e := storage.AtomicWrite(filepath.Join(metadata, "last-run.json"), data); e != nil && s.Log != nil {
				s.Log.Print("Could not write last-run.json")
			}
		}
	}()
	progress := SyncProgress{}
	publishProgress := func() {
		if s.OnProgress == nil {
			return
		}
		progress.Stage = report.Stage
		progress.ChangesPlanned = report.PlannedItems + report.PlannedUpdates + report.PlannedFolders + report.PlannedAttachments + report.PlannedTrash
		progress.ChangesApplied = report.AddedItems + report.UpdatedItems + report.AddedFolders + report.AddedAttachments + report.TrashedItems
		s.OnProgress(progress)
	}
	stage := func(name string) {
		report.Stage = name
		if s.Log != nil {
			s.Log.Printf("Stage: %s", strings.ReplaceAll(name, "_", " "))
		}
		publishProgress()
	}
	staging, err := cfg.Sync.MakeTempDir("sync-")
	if err != nil {
		return report, fmt.Errorf("create private staging directory: %w", err)
	}
	defer os.RemoveAll(staging)
	clients := []vault.Client{}
	defer func() {
		for _, client := range clients {
			client.Close()
		}
	}()
	snapshots := make([]vault.Vault, len(endpoints))
	files := make([]vault.Files, len(endpoints))
	for i, role := range roles {
		progress.Endpoint = endpoints[i].Name
		account := endpoints[i].Account
		client := s.Factory(account, cfg.Sync.EndpointDir(role), cfg.Sync)
		clients = append(clients, client)
		stage(fmt.Sprintf("endpoint_%d_login", i+1))
		if err := client.Login(ctx); err != nil {
			return report, err
		}
		if cli, ok := client.(*vault.CLI); ok && cli.RecoveredLogin() {
			report.RecoveredErrors++
		}
		stage(fmt.Sprintf("endpoint_%d_snapshot", i+1))
		v, err := client.Snapshot(ctx)
		if err != nil {
			return report, err
		}
		if err := vault.Validate(v); err != nil {
			return report, err
		}
		snapshots[i] = v
		report.Inventories = append(report.Inventories, Inventory{role, len(v.Items), s.Now().UTC()})
		progress.VaultsChecked++
		progress.ItemsChecked += len(v.Items)
		publishProgress()
	}
	progress.Endpoint = ""
	capture := false
	backupPaths := map[string]string{}
	if manageBackups {
		capture = expectCapture || s.BackupDue()
		if !capture {
			pair, ok := backup.Latest(cfg.Backup.Directory, backupMetadata, identity, roles...)
			if !ok {
				capture = true
			} else {
				backupPaths = pair.Paths(cfg.Backup.Directory)
				for _, path := range backupPaths {
					result, err := backup.CheckArchive(path, cfg.Backup.Password, s.Now())
					if !result.At.IsZero() {
						recordMetric(backup.RecordVerification(backupMetadata, filepath.Base(path), result))
					}
					if err != nil {
						capture = true
						if s.Log != nil {
							s.Log.Printf("Backup %q failed verification: %v; capturing new snapshots", path, err)
						}
						break
					}
				}
			}
		}
		expectCapture = capture
	}
	caches := make([]*vault.HashCache, len(endpoints))
	hashCachePath := func(role string) string {
		return filepath.Join(cfg.Sync.EndpointDir(role), "hashes.json")
	}
	for i, role := range roles {
		progress.Endpoint = endpoints[i].Name
		stage(fmt.Sprintf("endpoint_%d_attachments", i+1))
		cachePath := hashCachePath(role)
		cache, err := vault.LoadHashCache(cachePath, identity+":"+role)
		if err != nil {
			return report, err
		}
		caches[i] = cache
		files[i], err = vault.CollectCached(ctx, snapshots[i], clients[i], filepath.Join(staging, role), cache, capture)
		if err != nil {
			return report, err
		}
		data, err := json.Marshal(cache)
		if err != nil {
			return report, err
		}
		if err := storage.AtomicWrite(cachePath, data); err != nil {
			return report, err
		}
	}
	progress.Endpoint = ""
	stage("plan")
	plans := make([]endpointPlan, len(endpoints))
	var links *linkPlan
	var trashWrites trashPlan
	var trashClients []vault.TrashClient
	names := make([]string, len(endpoints))
	for i, endpoint := range endpoints {
		names[i] = endpoint.Name
	}
	if !backupOnly && (cfg.Sync.PropagateEdits || cfg.Sync.PropagateDeletions) {
		var trash []map[string]bool
		if cfg.Sync.PropagateDeletions {
			trash = make([]map[string]bool, len(clients))
			for i, client := range clients {
				reader, ok := client.(vault.TrashClient)
				if !ok {
					return report, fmt.Errorf("%s: vault client does not support Trash", names[i])
				}
				trashClients = append(trashClients, reader)
				trash[i], err = reader.ListTrash(ctx, false)
				if err != nil {
					return report, fmt.Errorf("%s Trash: %w", names[i], err)
				}
			}
		}
		links, err = loadLinkPlan(filepath.Join(metadata, "item-links.json"), roles, snapshots, trash, cfg.Sync.PropagateEdits)
		if err != nil {
			return report, err
		}
		report.LinksChecked = true
		trashWrites = links.planTrash(names, cfg.Backup.Enabled(), options.resolve == nil, &report)
		defer func() { report.Conflicts = links.conflicts(names, options.inspectConflicts) }()
	}
	if options.inspectConflicts {
		report.Status = "success"
		stage("done")
		return report, nil
	}
	if options.resolve != nil {
		plans, err = links.resolutionPlans(*options.resolve, snapshots, names)
		if err != nil {
			return report, err
		}
		defer func() {
			group := &links.groups[options.resolve.Group-1]
			if err != nil && group.state.Conflict && !group.blocked {
				group.freeze("Some linked copies could not be updated. Review the current versions.")
			}
		}()
		for _, plan := range plans {
			report.PlannedUpdates += len(plan.updates)
			report.PlannedFolders += len(plan.plan.Folders)
		}
	} else if !backupOnly {
		for i := range endpoints {
			source, origins := combineSources(snapshots, i)
			var planOptions vault.PlanOptions
			var updates []itemUpdate
			if links != nil {
				source, planOptions, updates = links.options(source, origins, i, cfg.Sync.ImportLimit, &report, names)
			}
			plan, err := vault.BuildPlanWithOptions(source, snapshots[i], cfg.Sync.ImportLimit, planOptions)
			if err != nil {
				return report, fmt.Errorf("%s: %w", endpoints[i].Name, err)
			}
			plans[i] = endpointPlan{plan: plan, origins: origins, updates: updates}
			report.PlannedItems += len(plan.Items)
			report.PlannedFolders += len(plan.Folders)
			report.PlannedAttachments += len(plan.Attachments)
			report.PlannedPasskeys += plan.Passkeys
			report.Skipped += plan.Skipped
			report.Limited += plan.Limited
			for _, action := range plan.Actions {
				action.ToEndpoint = endpoints[i].Name
				if origin, ok := origins[action.SourceID]; ok {
					action.SourceID = origin.id
					action.FromEndpoint = endpoints[origin.endpoint].Name
				}
				report.Actions = append(report.Actions, action)
			}
		}
	}
	progress.PlanReady = !backupOnly
	publishProgress()
	if report.PlannedTrash > 0 && !dryRun && !capture {
		capture, expectCapture = true, true
		for i, snapshot := range snapshots {
			for _, item := range snapshot.Items {
				if !vault.Personal(item) {
					continue
				}
				attachments, err := vault.Attachments(item)
				if err != nil {
					return report, err
				}
				for _, attachment := range attachments {
					key := vault.FileKey{ItemID: vault.Text(item["id"]), AttachmentID: vault.Text(attachment["id"])}
					path, err := vault.EnsureStaged(ctx, snapshot, clients[i], files[i], key, filepath.Join(staging, roles[i]))
					if err != nil {
						return report, err
					}
					files[i][key] = path
				}
			}
		}
	}
	if manageBackups {
		stage("backup")
		paths := backupPaths
		create := capture
		if create {
			expectCapture = true
			for i, role := range roles {
				archive, err := backup.WriteVerifiedFiles(snapshots[i], files[i], cfg.Backup.Directory, staging, cfg.Backup.Password, role, s.Now())
				if err != nil {
					return report, err
				}
				paths[role] = archive.Path
				recordMetric(backup.RecordVerification(backupMetadata, filepath.Base(archive.Path), backup.Verification{
					At: s.Now().UTC(), Modified: archive.Modified, Size: archive.Size, OK: true,
				}))
				captureResult.Saved = append(captureResult.Saved, role)
			}
			if err := backup.SaveSet(cfg.Backup.Directory, backupMetadata, identity, paths, s.Now()); err != nil {
				return report, err
			}
			report.BackupCreated = true
			captureResult.At = s.Now().UTC()
			recordMetric(backup.RecordCapture(backupMetadata, captureResult))
			recordMetric(backup.MeasureStorage(cfg.Backup.Directory, backupMetadata, captureResult.At, 0))
		}
		report.BackupPaths = paths
	}
	if !dryRun && !backupOnly {
		if links != nil {
			if err := links.save(); err != nil {
				return report, err
			}
		}
		for i, work := range plans {
			progress.Endpoint = endpoints[i].Name
			items, folders, attachments := report.AddedItems, report.AddedFolders, report.AddedAttachments
			passkeys, updates := report.AddedPasskeys, report.UpdatedItems
			stageAttachment := func(origin itemOrigin, attachmentID string) (string, error) {
				idx := origin.endpoint
				path, err := vault.EnsureStaged(ctx, snapshots[idx], clients[idx], files[idx],
					vault.FileKey{ItemID: origin.id, AttachmentID: attachmentID}, filepath.Join(staging, roles[idx]))
				if err != nil {
					// Invalidate derived hashes so the next pass fetches fresh bytes.
					caches[idx].Entries = map[string]string{}
					if data, e := json.Marshal(caches[idx]); e == nil {
						_ = storage.AtomicWrite(hashCachePath(roles[idx]), data)
					}
				}
				return path, err
			}
			applyErr := applyPlan(ctx, i, work, clients[i], snapshots[i], roles, staging, stageAttachment, links, &report, stage, publishProgress)
			if options.resolve == nil {
				report.EndpointResults = append(report.EndpointResults, EndpointResult{
					Role: roles[i], Failed: applyErr != nil,
					Items: report.AddedItems - items, Folders: report.AddedFolders - folders,
					Attachments: report.AddedAttachments - attachments, Passkeys: report.AddedPasskeys - passkeys,
					Updates: report.UpdatedItems - updates,
				})
			}
			if applyErr != nil {
				return report, fmt.Errorf("%s: %w", endpoints[i].Name, applyErr)
			}
		}
		if links != nil {
			links.finish(options.resolve)
			links.rememberTrashBaselines()
			if err := links.save(); err != nil {
				return report, err
			}
			if options.resolve != nil && links.groups[options.resolve.Group-1].blocked {
				return report, ErrConflictChanged
			}
		}
		if report.PlannedTrash > 0 {
			if !report.BackupCreated {
				return report, errors.New("moving linked copies to Trash requires a fresh verified backup")
			}
			stage("trash_items")
			if err := links.applyTrash(ctx, trashClients, trashWrites, names, &report); err != nil {
				return report, err
			}
			publishProgress()
		}
	}
	progress.Endpoint = ""
	if manageBackups {
		stage("retention")
		report.Pruned, err = backup.Prune(cfg.Backup.Directory, cfg.Backup, slices.Collect(maps.Values(report.BackupPaths)), s.Now(), roles...)
		if err != nil {
			return report, err
		}
		recordMetric(backup.VerifyRetained(cfg.Backup.Directory, backupMetadata, cfg.Backup.Password, s.Now()))
	}
	report.Status = "success"
	stage("done")
	return report, nil
}

func applyPlan(ctx context.Context, receiver int, work endpointPlan, dest vault.Client, destination vault.Vault,
	roles []string, staging string, stageAttachment func(itemOrigin, string) (string, error),
	links *linkPlan, report *Report, stage func(string), publishProgress func()) error {
	plan := work.plan
	folders := map[string]string{}
	for _, f := range destination.Folders {
		if folders[f.Name] == "" {
			folders[f.Name] = f.ID
		}
	}
	stage("create_folders")
	for _, name := range plan.Folders {
		id, err := dest.CreateFolder(ctx, name)
		if err != nil {
			return fmt.Errorf("destination folder name=%q: %w", name, err)
		}
		if id == "" {
			return fmt.Errorf("destination folder name=%q: creation returned an empty ID", name)
		}
		folders[name] = id
		report.AddedFolders++
		publishProgress()
	}
	ids := map[int]string{}
	items := map[string]vault.Object{}
	for _, item := range destination.Items {
		items[vault.Text(item["id"])] = item
	}
	if len(work.updates) != 0 {
		stage("edit_items")
		editErr := links.applyEdits(ctx, receiver, dest, work.updates, folders, items, report)
		publishProgress()
		if err := errors.Join(editErr, links.save()); err != nil {
			return err
		}
	}
	stage("create_items")
	payloads := make([]vault.Object, 0, len(plan.Items))
	indices := make([]int, 0, len(plan.Items))
	for i, addition := range plan.Items {
		if links != nil && links.groupBlocked(work.origins[addition.SourceID]) {
			continue
		}
		data := vault.Clone(addition.Payload)
		data["folderId"] = nil
		if addition.FolderName != "" {
			id := folders[addition.FolderName]
			if id == "" {
				sourceID := addition.SourceID
				if origin, ok := work.origins[sourceID]; ok {
					sourceID = origin.id
				}
				return fmt.Errorf("destination item (name=%q, source item ID=%q): destination folder name=%q was not found", vault.Text(data["name"]), sourceID, addition.FolderName)
			}
			data["folderId"] = id
		}
		payloads = append(payloads, data)
		indices = append(indices, i)
	}
	createdItems, err := dest.CreateItems(ctx, payloads)
	if len(createdItems) > len(payloads) {
		return errors.New("destination returned more verified items than requested")
	}
	for i, created := range createdItems {
		if idErr := vault.CheckID(created); idErr != nil {
			return fmt.Errorf("destination item %q: %w", vault.Text(payloads[i]["name"]), idErr)
		}
		id := vault.Text(created["id"])
		original := indices[i]
		ids[original] = id
		items[id] = created
		origin, hasOrigin := work.origins[plan.Items[original].SourceID]
		if hasOrigin && roles[origin.endpoint] != "" {
			report.recordTransfer(roles[origin.endpoint], roles[receiver])
		}
		if links != nil {
			links.recordCopy(links.byItem[itemRef{origin.endpoint, origin.id}], receiver, created)
		}
		report.AddedItems++
		keys, _ := vault.Credentials(payloads[i])
		report.AddedPasskeys += len(keys)
	}
	publishProgress()
	if links != nil && len(createdItems) > 0 {
		err = errors.Join(err, links.save())
	}
	if err != nil {
		return err
	}
	if len(createdItems) != len(payloads) {
		return errors.New("destination did not verify every created item")
	}
	stage("create_attachments")
	for _, transfer := range plan.Attachments {
		origin, ok := work.origins[transfer.SourceID]
		if !ok {
			return errors.New("missing attachment origin")
		}
		if links != nil && links.groupBlocked(origin) {
			continue
		}
		target := transfer.DestinationID
		if target == "" {
			target = ids[transfer.NewItemIndex]
		}
		wrap := func(err error) error {
			return fmt.Errorf("attachment (filename=%q, source item ID=%q, source attachment ID=%q, destination item ID=%q): %w", transfer.Filename, origin.id, transfer.AttachmentID, target, err)
		}
		path, err := stageAttachment(origin, transfer.AttachmentID)
		if err != nil {
			return wrap(err)
		}
		if target == "" || path == "" {
			return wrap(errors.New("missing attachment transfer target or bytes"))
		}
		previous, err := vault.Attachments(items[target])
		if err != nil {
			return wrap(err)
		}
		old := map[string]bool{}
		for _, a := range previous {
			old[vault.Text(a["id"])] = true
		}
		saved, err := dest.Upload(ctx, target, path)
		if err != nil {
			return wrap(err)
		}
		if vault.Text(saved["id"]) != target {
			return wrap(errors.New("attachment upload returned an invalid parent"))
		}
		attachments, err := vault.Attachments(saved)
		if err != nil {
			return wrap(err)
		}
		uploaded := []vault.Object{}
		for _, a := range attachments {
			if !old[vault.Text(a["id"])] && vault.Text(a["fileName"]) == transfer.Filename {
				uploaded = append(uploaded, a)
			}
		}
		if len(uploaded) != 1 {
			return wrap(errors.New("destination did not return the new attachment; inspect before retrying"))
		}
		dir, err := os.MkdirTemp(staging, "verify-")
		if err != nil {
			return wrap(err)
		}
		verify := filepath.Join(dir, transfer.Filename)
		if err := dest.Download(ctx, target, vault.Text(uploaded[0]["id"]), verify); err != nil {
			return wrap(err)
		}
		info, e := os.Lstat(verify)
		if e != nil || !info.Mode().IsRegular() {
			return wrap(errors.New("verification attachment is missing or invalid"))
		}
		actual, err := vault.FileDigest(verify)
		if err != nil {
			return wrap(err)
		}
		expected, err := vault.FileDigest(path)
		if err != nil {
			return wrap(err)
		}
		if actual != expected {
			return wrap(errors.New("destination attachment verification failed"))
		}
		carryAttachmentDigests(previous, attachments)
		uploaded[0]["sha256"] = actual
		items[target] = saved
		report.AddedAttachments++
		publishProgress()
	}
	if links != nil {
		links.observeApplied(receiver, items, folders)
	}
	return nil
}
