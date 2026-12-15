package syncing

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"syncwarden/internal/backup"
	"syncwarden/internal/storage"
	"syncwarden/internal/vault"
)

type memoryVault struct {
	data                        vault.Vault
	blobs                       map[string][]byte
	writes, closed              int
	downloads                   int
	failUpload, corruptDownload bool
	beforeEdit                  func()
	failEdit                    bool
}

func (m *memoryVault) Login(context.Context) error { return nil }
func (m *memoryVault) Snapshot(context.Context) (vault.Vault, error) {
	data, _ := json.Marshal(m.data)
	var v vault.Vault
	err := vault.Decode(data, &v)
	return v, err
}
func (m *memoryVault) CreateFolder(_ context.Context, name string) (string, error) {
	m.writes++
	id := fmt.Sprintf("folder-%d", m.writes)
	m.data.Folders = append(m.data.Folders, vault.Folder{ID: id, Name: name})
	return id, nil
}
func (m *memoryVault) CreateItems(_ context.Context, items []vault.Object) ([]vault.Object, error) {
	created := make([]vault.Object, 0, len(items))
	for _, item := range items {
		m.writes++
		item = vault.Clone(item)
		item["id"] = fmt.Sprintf("item-%d", m.writes)
		m.data.Items = append(m.data.Items, item)
		created = append(created, vault.Clone(item))
	}
	return created, nil
}

func (m *memoryVault) EditItems(_ context.Context, edits []vault.ItemEdit) ([]vault.EditResult, error) {
	if len(edits) > 0 {
		if m.beforeEdit != nil {
			m.beforeEdit()
		}
		if m.failEdit {
			return nil, errors.New("fixture edit transport failure")
		}
	}
	results := make([]vault.EditResult, len(edits))
	for i, edit := range edits {
		for j, item := range m.data.Items {
			if item["id"] != edit.Before["id"] {
				continue
			}
			if vault.VerifyItem(edit.Before, item) != nil {
				results[i].Conflict = "stale destination"
				break
			}
			updated := vault.Clone(edit.Payload)
			for _, field := range []string{"id", "revisionDate", "attachments"} {
				updated[field] = item[field]
			}
			m.data.Items[j] = updated
			m.writes++
			results[i].Item = vault.Clone(updated)
			break
		}
	}
	return results, nil
}
func (m *memoryVault) Download(_ context.Context, itemID, id, path string) error {
	m.downloads++
	data, ok := m.blobs[itemID+"/"+id]
	if !ok {
		return errors.New("unknown attachment")
	}
	if m.corruptDownload {
		data = []byte("corrupt")
	}
	return os.WriteFile(path, data, 0600)
}
func (m *memoryVault) Upload(_ context.Context, itemID, path string) (vault.Object, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	for _, item := range m.data.Items {
		if vault.Text(item["id"]) == itemID {
			m.writes++
			id := fmt.Sprintf("attachment-%d", m.writes)
			attachments, _ := item["attachments"].([]any)
			item["attachments"] = append(attachments, vault.Object{"id": id, "fileName": filepath.Base(path), "size": fmt.Sprint(len(data))})
			m.blobs[itemID+"/"+id] = data
			if m.failUpload {
				m.failUpload = false
				return nil, errors.New("accepted upload but connection lost")
			}
			return vault.Clone(item), nil
		}
	}
	return nil, errors.New("unknown parent")
}
func (m *memoryVault) Close() { m.closed++ }

func fixture(t *testing.T) (*Synchronizer, *memoryVault, *memoryVault) {
	t.Helper()
	root := t.TempDir()
	login := vault.Object{"id": "source-login", "type": 1, "name": "Login", "folderId": "source-folder", "login": vault.Object{"username": "fixture", "password": "fixture password", "fido2Credentials": []any{vault.Object{"credentialId": "fixture-key", "keyType": "public-key", "keyAlgorithm": "ECDSA", "keyCurve": "P-256", "keyValue": "synthetic private key", "rpId": "example.invalid", "creationDate": "2026-01-01T00:00:00Z", "counter": "0", "discoverable": "true"}}}, "attachments": []any{vault.Object{"id": "source-attachment", "fileName": "fixture.bin", "size": "3"}}}
	source := &memoryVault{data: vault.Vault{Items: []vault.Object{login}, Folders: []vault.Folder{{ID: "source-folder", Name: "Folder"}}}, blobs: map[string][]byte{"source-login/source-attachment": {0, 255, 1}}}
	dest := &memoryVault{data: vault.Vault{Items: []vault.Object{{"id": "sentinel", "type": 2, "name": "Sentinel", "notes": "preserve", "secureNote": vault.Object{"type": 0}}}, Folders: []vault.Folder{}}, blobs: map[string][]byte{}}
	cfg := storage.Config{Endpoints: []storage.Endpoint{{Name: "Endpoint 1", Account: storage.Account{Server: "https://source.invalid", ClientID: "source"}}, {Name: "Endpoint 2", Account: storage.Account{Server: "https://dest.invalid", ClientID: "dest"}}}, Backup: storage.Backup{Directory: filepath.Join(root, "backups"), Password: "fixture backup password", Rules: []storage.Rule{{Period: "daily", Keep: 7}}}, Sync: storage.Sync{StateDir: filepath.Join(root, "state")}}
	s := NewSynchronizer(cfg, nil)
	s.Now = func() time.Time { return time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC) }
	s.Factory = func(a storage.Account, _ string, _ storage.Sync) vault.Client {
		if a.ClientID == "source" {
			return source
		}
		return dest
	}
	return s, source, dest
}

func TestSyncPreviewCopyRepeatAndCalendarBackup(t *testing.T) {
	s, source, dest := fixture(t)
	factory := s.Factory
	roles := EndpointRoles(s.Config)
	var profiles []string
	s.Factory = func(account storage.Account, dir string, settings storage.Sync) vault.Client {
		profiles = append(profiles, dir)
		return factory(account, dir, settings)
	}
	r, err := s.Do(context.Background(), true, false)
	if err != nil {
		t.Fatal(err)
	}
	if r.PlannedItems != 2 || r.PlannedAttachments != 1 || r.PlannedPasskeys != 1 || !r.BackupCreated || dest.writes != 0 {
		t.Fatalf("bad preview %+v", r)
	}
	v, err := backup.Read(r.BackupPaths[EndpointRoles(s.Config)[0]], s.Config.Backup.Password)
	if err != nil || len(v.AttachmentData) != 1 || string(v.AttachmentData[0].Data) != string([]byte{0, 255, 1}) {
		t.Fatalf("incomplete backup: %+v %v", v, err)
	}
	if !slices.Equal(profiles, []string{
		filepath.Join(s.Config.Sync.StateDir, "endpoints", roles[0]),
		filepath.Join(s.Config.Sync.StateDir, "endpoints", roles[1]),
	}) {
		t.Fatalf("unexpected endpoint profiles: %v", profiles)
	}
	for _, profile := range profiles {
		if _, err := os.Stat(filepath.Join(profile, "hashes.json")); err != nil {
			t.Fatalf("missing endpoint hash cache: %v", err)
		}
	}
	for _, name := range []string{"backup/last-backup.json", "backup/backup-history.json", "metadata/last-run.json"} {
		if _, err := os.Stat(filepath.Join(s.Config.Sync.StateDir, name)); err != nil {
			t.Fatalf("missing metadata %s: %v", name, err)
		}
	}
	if entries, err := os.ReadDir(filepath.Join(s.Config.Sync.StateDir, "temp")); err != nil || len(entries) != 0 {
		t.Fatalf("backup left working files behind: %v, %v", entries, err)
	}
	r, err = s.Do(context.Background(), false, false)
	if err != nil {
		t.Fatal(err)
	}
	if r.AddedItems != 2 || r.AddedFolders != 1 || r.AddedAttachments != 1 || r.AddedPasskeys != 1 || r.BackupCreated {
		t.Fatalf("bad copy %+v", r)
	}
	writes := dest.writes
	r, err = s.Do(context.Background(), false, false)
	if err != nil {
		t.Fatal(err)
	}
	if r.PlannedItems != 0 || r.PlannedAttachments != 0 || dest.writes != writes {
		t.Fatalf("not idempotent %+v", r)
	}
	if vault.Text(dest.data.Items[0]["id"]) != "sentinel" || vault.Text(dest.data.Items[0]["notes"]) != "preserve" {
		t.Fatal("sentinel changed")
	}
	// An overdue capture must not synchronize an item added since the last pass.
	source.data.Items = append(source.data.Items, vault.Object{"id": "pending", "name": "Pending", "type": 2, "secureNote": vault.Object{"type": 0}})
	s.Now = func() time.Time { return time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC) }
	r, err = s.Do(context.Background(), false, true)
	if err != nil {
		t.Fatal(err)
	}
	if !r.BackupCreated || dest.writes != writes || len(dest.data.Items) != 2 {
		t.Fatalf("backup-only wrote destination %+v", r)
	}
	if source.closed != 4 || dest.closed != 4 {
		t.Fatal("clients were not closed")
	}
}

func TestSyncResumesAfterAmbiguousUpload(t *testing.T) {
	s, _, dest := fixture(t)
	dest.failUpload = true
	r, err := s.Do(context.Background(), false, false)
	if err == nil || r.Stage != "create_attachments" || r.AddedItems != 2 || r.AddedAttachments != 0 {
		t.Fatalf("expected partial upload failure: %+v %v", r, err)
	}
	writes := dest.writes
	r, err = s.Do(context.Background(), false, false)
	if err != nil {
		t.Fatal(err)
	}
	if r.PlannedItems != 0 || r.PlannedAttachments != 0 || dest.writes != writes {
		t.Fatalf("accepted upload duplicated on retry %+v", r)
	}
	data, err := os.ReadFile(filepath.Join(s.Config.Sync.MetadataDir(), "last-run.json"))
	if err != nil {
		t.Fatal(err)
	}
	var saved Report
	if err := json.Unmarshal(data, &saved); err != nil || saved.Status != "success" {
		t.Fatalf("bad saved report %s", data)
	}
}

func TestSyncRejectsCorruptUploadAndKeepsPartialProgress(t *testing.T) {
	s, _, dest := fixture(t)
	dest.corruptDownload = true
	r, err := s.Do(context.Background(), false, false)
	if err == nil || r.Stage != "create_attachments" || r.AddedItems != 2 {
		t.Fatalf("corrupt upload was not detected: %+v %v", r, err)
	}
	if len(dest.data.Items) != 2 {
		t.Fatal("partial item progress was lost")
	}
}

func TestSyncLockAndBackupFailurePreventWrites(t *testing.T) {
	s, _, dest := fixture(t)
	release, err := lock(s.Config.Sync.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Do(context.Background(), false, false); err == nil {
		t.Fatal("overlapping sync accepted")
	}
	release()
	if err := os.WriteFile(s.Config.Backup.Directory, []byte("not a directory"), 0600); err != nil {
		t.Fatal(err)
	}
	r, err := s.Do(context.Background(), false, false)
	if err == nil || r.Stage != "backup" || dest.writes != 0 {
		t.Fatalf("backup failure allowed writes: %+v %v", r, err)
	}
	if dest.closed != 1 {
		t.Fatal("failed operation did not close destination")
	}
}

func TestSyncWithBackupsDisabled(t *testing.T) {
	s, _, dest := fixture(t)
	// Leave existing archives in place to ensure disabling also skips pruning.
	if _, err := s.Do(context.Background(), true, false); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadDir(s.Config.Backup.Directory)
	if err != nil {
		t.Fatal(err)
	}
	s.Config.Backup.Rules = nil
	s.Config.Backup.Password = ""
	if s.BackupDue() {
		t.Fatal("disabled backups reported due")
	}
	r, err := s.Do(context.Background(), false, false)
	if err != nil {
		t.Fatal(err)
	}
	if r.AddedItems != 2 || r.AddedAttachments != 1 || r.BackupCreated || len(r.BackupPaths) != 0 || r.Pruned != 0 || r.Policy["enabled"] != false {
		t.Fatalf("unexpected disabled backup run: %+v", r)
	}
	after, err := os.ReadDir(s.Config.Backup.Directory)
	if err != nil {
		t.Fatal(err)
	}
	if len(before) != len(after) {
		t.Fatal("disabled backups changed existing archives")
	}
	for i := range before {
		if before[i].Name() != after[i].Name() {
			t.Fatal("existing archive changed")
		}
	}
	// A fresh installation needs no writable backup location at all.
	s.Config.Backup.Directory = filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(s.Config.Backup.Directory, []byte("untouched"), 0600); err != nil {
		t.Fatal(err)
	}
	writes := dest.writes
	if _, err := s.Do(context.Background(), true, false); err != nil {
		t.Fatal(err)
	}
	if dest.writes != writes {
		t.Fatal("dry run wrote destination")
	}
}

func TestSyncErrorHasStageRecordAndPersistedReason(t *testing.T) {
	s, source, dest := fixture(t)
	source.data.Items[0]["type"] = 6
	source.data.Items[0]["name"] = "Deployment key"
	r, err := s.Do(context.Background(), true, false)
	for _, fragment := range []string{"endpoint 1 inventory:", `name="Deployment key"`, `id="source-login"`, "unsupported item type 6 (bank account)"} {
		if err == nil || !strings.Contains(err.Error(), fragment) {
			t.Fatalf("missing %q in error: %v", fragment, err)
		}
	}
	if r.Error != err.Error() || dest.writes != 0 {
		t.Fatal("failure report differs or destination was written")
	}
	data, readErr := os.ReadFile(filepath.Join(s.Config.Sync.MetadataDir(), "last-run.json"))
	if readErr != nil {
		t.Fatal(readErr)
	}
	var saved Report
	if json.Unmarshal(data, &saved) != nil || saved.Error != r.Error {
		t.Fatal("error reason not persisted")
	}
	if strings.Contains(string(data), "fixture password") {
		t.Fatal("password leaked into report")
	}
}

func TestSyncUsesCacheButCapturesFreshBackupBytes(t *testing.T) {
	s, source, dest := fixture(t)
	s.Config.Backup.Rules = nil
	source.data.Items[0]["revisionDate"] = "source-v1"
	for range 2 {
		r, err := s.Do(context.Background(), true, false)
		if err != nil || r.PlannedAttachments != 1 {
			t.Fatalf("preview: %+v %v", r, err)
		}
	}
	if source.downloads != 1 {
		t.Fatalf("unchanged preview redownloaded %d times", source.downloads)
	}
	if _, err := s.Do(context.Background(), false, false); err != nil {
		t.Fatal(err)
	}
	if source.downloads != 2 {
		t.Fatal("transfer did not fetch cached source bytes on demand")
	}
	dest.data.Items[1]["revisionDate"] = "destination-v1"
	for range 2 {
		if _, err := s.Do(context.Background(), true, false); err != nil {
			t.Fatal(err)
		}
	}
	beforeSource, beforeDest := source.downloads, dest.downloads
	s.Config.Backup.Rules = []storage.Rule{{Period: "daily", Keep: 7}}
	r, err := s.Do(context.Background(), true, false)
	if err != nil {
		t.Fatal(err)
	}
	if !r.BackupCreated || source.downloads != beforeSource+1 || dest.downloads != beforeDest+1 {
		t.Fatalf("due backup reused only digests: %+v", r)
	}
	v, err := backup.Read(r.BackupPaths[EndpointRoles(s.Config)[0]], s.Config.Backup.Password)
	if err != nil || len(v.AttachmentData) != 1 || len(v.AttachmentData[0].Data) != 3 {
		t.Fatalf("backup missing bytes: %v", err)
	}
}

func TestThreeEndpointsConvergeWithoutDuplicatingSharedItems(t *testing.T) {
	s, a, c := fixture(t)
	original, err := a.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// A and B have the same IDs and login content but different attachment bytes.
	b := &memoryVault{data: original, blobs: map[string][]byte{"source-login/source-attachment": {3, 4, 5}}}
	s.Config.Endpoints = append(s.Config.Endpoints, storage.Endpoint{
		Name: "Third vault", Account: storage.Account{Server: "https://third.invalid", ClientID: "third"},
	})
	originalFactory := s.Factory
	s.Factory = func(account storage.Account, dir string, opts storage.Sync) vault.Client {
		if account.ClientID == "third" {
			return b
		}
		return originalFactory(account, dir, opts)
	}
	ctx := context.Background()
	preview, err := s.Do(ctx, true, false)
	if err != nil || preview.PlannedItems != 3 || preview.PlannedAttachments != 4 ||
		len(preview.BackupPaths) != 3 || a.writes+b.writes+c.writes != 0 {
		t.Fatalf("preview did not match the expected union: %+v %v", preview, err)
	}
	var progress []SyncProgress
	s.OnProgress = func(update SyncProgress) { progress = append(progress, update) }
	report, err := s.Do(ctx, false, false)
	if err != nil || report.AddedItems != preview.PlannedItems || report.AddedAttachments != preview.PlannedAttachments {
		t.Fatalf("copy diverged from preview: %+v %v", report, err)
	}
	if len(preview.EndpointResults) != 0 || len(report.EndpointResults) != 3 {
		t.Fatalf("unexpected per-destination results: %+v", report.EndpointResults)
	}
	changes := preview.PlannedItems + preview.PlannedFolders + preview.PlannedAttachments
	if len(progress) == 0 {
		t.Fatal("sync did not report any progress")
	}
	if last := progress[len(progress)-1]; last != (SyncProgress{
		Stage: "done", VaultsChecked: 3, ItemsChecked: 3, PlanReady: true,
		ChangesPlanned: changes, ChangesApplied: changes,
	}) {
		t.Fatalf("unexpected final progress: %+v", last)
	}
	var sawInventory, sawPartialTransfer bool
	for _, update := range progress {
		sawInventory = sawInventory || update.VaultsChecked == 1 && update.ItemsChecked == 1 && !update.PlanReady
		sawPartialTransfer = sawPartialTransfer || update.Stage == "create_items" && update.Endpoint != "" &&
			update.ChangesApplied > 0 && update.ChangesApplied < changes
	}
	if !sawInventory || !sawPartialTransfer {
		t.Fatal("expected progress during inventory and verified writes")
	}
	roles := EndpointRoles(s.Config)
	for i, result := range report.EndpointResults {
		if result.Role != roles[i] || result.Failed || result.Items != 1 || result.Attachments == 0 {
			t.Fatalf("destination %d did not report its own transfers: %+v", i, result)
		}
	}
	for i, client := range []*memoryVault{a, b, c} {
		if len(client.data.Items) != 2 || len(client.blobs) != 2 {
			t.Fatalf("endpoint %d did not receive the union", i+1)
		}
		var bytesA, bytesB bool
		for _, data := range client.blobs {
			bytesA = bytesA || string(data) == string([]byte{0, 255, 1})
			bytesB = bytesB || string(data) == string([]byte{3, 4, 5})
		}
		if !bytesA || !bytesB {
			t.Fatalf("endpoint %d did not receive both original attachments", i+1)
		}
	}
	repeat, err := s.Do(ctx, false, false)
	if err != nil || repeat.AddedItems != 0 || repeat.AddedAttachments != 0 {
		t.Fatalf("repeat did not converge: %+v %v", repeat, err)
	}
}
