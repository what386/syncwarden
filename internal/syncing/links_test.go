package syncing

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"syncwarden/internal/storage"
	"syncwarden/internal/vault"
)

const linkedRevision = "2026-01-01T12:00:00Z"

func note(id, content string) vault.Object {
	return vault.Object{"id": id, "type": 2, "name": "Linked note", "notes": content, "revisionDate": linkedRevision, "secureNote": vault.Object{"type": 0}}
}

func linkFixture(t *testing.T, inventories ...[]vault.Object) (*Synchronizer, []*memoryVault) {
	t.Helper()
	cfg := storage.Config{Sync: storage.Sync{StateDir: t.TempDir(), PropagateEdits: true}}
	clients := make([]*memoryVault, len(inventories))
	byAccount := map[string]*memoryVault{}
	for i, items := range inventories {
		name := string(rune('A' + i))
		cfg.Endpoints = append(cfg.Endpoints, storage.Endpoint{Name: name, Account: storage.Account{Server: "https://" + name + ".invalid", ClientID: name}})
		clients[i] = &memoryVault{data: vault.Vault{Items: items, Folders: []vault.Folder{}}, blobs: map[string][]byte{}}
		byAccount[name] = clients[i]
	}
	s := NewSynchronizer(cfg, nil)
	s.Factory = func(account storage.Account, _ string, _ storage.Sync) vault.Client {
		return byAccount[account.ClientID]
	}
	return s, clients
}

func syncLinks(t *testing.T, s *Synchronizer) Report {
	t.Helper()
	report, err := s.Do(context.Background(), false, false)
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func TestLinkedEditsPropagateAndMissingCopyStaysMissing(t *testing.T) {
	s, clients := linkFixture(t, []vault.Object{note("a", "baseline")}, []vault.Object{note("b", "baseline")}, []vault.Object{note("c", "baseline")})
	ctx := context.Background()
	path := filepath.Join(s.Config.Sync.MetadataDir(), "item-links.json")
	if preview, err := s.Preview(ctx); err != nil || preview.PlannedItems != 0 {
		t.Fatalf("bootstrap preview: %+v, %v", preview, err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("preview wrote item links: %v", err)
	}
	syncLinks(t, s)
	before, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(before), "Linked note") {
		t.Fatalf("item link persistence: %v", err)
	}
	clients[0].data.Folders = []vault.Folder{{ID: "a-folder", Name: "New folder"}}
	clients[0].data.Items[0]["folderId"] = "a-folder"
	clients[0].data.Items[0]["name"] = "Renamed"
	clients[0].data.Items[0]["notes"] = "new private content"
	preview, err := s.Preview(ctx)
	if err != nil || preview.PlannedUpdates != 2 || preview.PlannedItems != 0 || clients[1].writes != 0 {
		t.Fatalf("edit preview: %+v, %v", preview, err)
	}
	if after, _ := os.ReadFile(path); string(before) != string(after) {
		t.Fatal("preview changed item links")
	}
	report := syncLinks(t, s)
	if report.UpdatedItems != 2 || report.AddedItems != 0 || len(report.Directions) != 2 {
		t.Fatalf("edit sync: %+v", report)
	}
	roles := EndpointRoles(s.Config)
	for i, direction := range report.Directions {
		if direction != (TransferDirection{From: roles[0], To: roles[i+1], Items: 1}) {
			t.Fatalf("incorrect direction for verified edit: %+v", direction)
		}
	}
	for i := 1; i < len(clients); i++ {
		item := clients[i].data.Items[0]
		if item["id"] != string(rune('a'+i)) || item["name"] != "Renamed" ||
			item["notes"] != "new private content" || item["folderId"] != clients[i].data.Folders[0].ID {
			t.Fatalf("endpoint %d did not update in place", i)
		}
	}
	clients[2].data.Items = []vault.Object{}
	clients[0].data.Items[0]["notes"] = "another edit"
	if report = syncLinks(t, s); report.UpdatedItems != 1 || len(clients[2].data.Items) != 0 {
		t.Fatalf("missing copy was recreated or other edit was lost: %+v", report)
	}
	if data, err := os.ReadFile(path); err != nil || strings.Contains(string(data), "another edit") {
		t.Fatalf("item links stored item contents: %v", err)
	}
}

func TestLinkedEditConflictAndStaleResolution(t *testing.T) {
	s, clients := linkFixture(t, []vault.Object{note("a", "baseline")}, []vault.Object{note("b", "baseline")})
	ctx := context.Background()
	syncLinks(t, s)
	clients[0].data.Items[0]["notes"] = "first change"
	clients[1].data.Items[0]["notes"] = "second change"
	report := syncLinks(t, s)
	if len(report.Conflicts) != 1 || report.UpdatedItems != 0 || report.AddedItems != 0 {
		t.Fatalf("divergent edits were not preserved: %+v", report)
	}
	inspection, err := s.InspectConflicts(ctx)
	if err != nil || len(inspection.Conflicts) != 1 || !inspection.Conflicts[0].CanResolve ||
		len(inspection.Conflicts[0].Versions) != 2 {
		t.Fatalf("conflict inspection: %+v, %v", inspection, err)
	}
	conflict := inspection.Conflicts[0]
	choice := ConflictChoice{Group: conflict.Group, Version: conflict.Versions[0].Role, Stamp: conflict.Stamp}
	clients[1].data.Items[0]["notes"] = "changed again after opening"
	if _, err := s.ResolveConflict(ctx, choice); !errors.Is(err, ErrConflictChanged) || clients[1].writes != 0 {
		t.Fatalf("stale resolution was accepted: %v", err)
	}
	inspection, err = s.InspectConflicts(ctx)
	if err != nil || len(inspection.Conflicts) != 1 {
		t.Fatalf("recheck conflicts: %v", err)
	}
	choice.Stamp = inspection.Conflicts[0].Stamp
	report, err = s.ResolveConflict(ctx, choice)
	if err != nil || report.UpdatedItems != 1 || len(report.Conflicts) != 0 || clients[1].data.Items[0]["notes"] != "first change" {
		t.Fatalf("resolve conflict: %+v, %v", report, err)
	}
	if repeat := syncLinks(t, s); repeat.PlannedUpdates != 0 || len(repeat.Conflicts) != 0 {
		t.Fatalf("resolution did not converge: %+v", repeat)
	}
}

func TestDuplicateItemsAreNotLinked(t *testing.T) {
	s, clients := linkFixture(t, []vault.Object{note("a", "baseline"), note("a2", "baseline")}, []vault.Object{note("b", "baseline")})
	syncLinks(t, s)
	clients[0].data.Items[0]["notes"] = "independent edit"
	report := syncLinks(t, s)
	if report.UpdatedItems != 0 || report.AddedItems != 1 || clients[1].data.Items[0]["notes"] != "baseline" {
		t.Fatalf("ambiguous pre-existing copies were overwritten: %+v", report)
	}
}

func TestLinkedEditRetriesPartialSync(t *testing.T) {
	s, clients := linkFixture(t, []vault.Object{note("a", "baseline")}, []vault.Object{note("b", "baseline")}, []vault.Object{note("c", "baseline")})
	syncLinks(t, s)
	clients[0].data.Items[0]["notes"] = "edited"
	clients[2].failEdit = true
	report, err := s.Do(context.Background(), false, false)
	if err == nil || report.UpdatedItems != 1 || clients[1].writes != 1 || clients[2].writes != 0 {
		t.Fatalf("expected a partial update: %+v, %v", report, err)
	}
	clients[2].failEdit = false
	report = syncLinks(t, s)
	if report.UpdatedItems != 1 || clients[1].writes != 1 || clients[2].data.Items[0]["notes"] != "edited" {
		t.Fatalf("partial update did not converge: %+v", report)
	}
}

func TestLinkedEditPreservesDestinationChangedAfterPlanning(t *testing.T) {
	s, clients := linkFixture(t, []vault.Object{note("a", "baseline")}, []vault.Object{note("b", "baseline")})
	syncLinks(t, s)
	clients[0].data.Items[0]["notes"] = "source changed"
	clients[1].beforeEdit = func() { clients[1].data.Items[0]["notes"] = "destination changed during sync" }
	report := syncLinks(t, s)
	if report.UpdatedItems != 0 || len(report.Conflicts) != 1 || clients[1].data.Items[0]["notes"] != "destination changed during sync" {
		t.Fatalf("a concurrent edit was not preserved: %+v", report)
	}
}

func TestLinkedEditsKeepAttachmentsAndPasskeys(t *testing.T) {
	s, source, dest := fixture(t)
	s.Config.Backup.Rules = nil
	s.Config.Sync.PropagateEdits = true
	syncLinks(t, s)
	var copied vault.Object
	for _, item := range dest.data.Items {
		if item["name"] == "Login" {
			copied = item
		}
	}
	if copied == nil {
		t.Fatal("initial copy is missing")
	}
	source.data.Items[0]["notes"] = "a note was edited"
	report := syncLinks(t, s)
	for _, item := range dest.data.Items {
		if item["id"] == copied["id"] {
			attachments, _ := vault.Attachments(item)
			keys, _ := vault.ComparableCredentials(item)
			if report.UpdatedItems != 1 || report.AddedAttachments != 0 || report.AddedItems != 0 ||
				len(attachments) != 1 || len(keys) != 1 || item["notes"] != "a note was edited" {
				t.Fatalf("linked update did not preserve files and passkeys: %+v", report)
			}
			return
		}
	}
	t.Fatal("linked update replaced the destination ID")
}
