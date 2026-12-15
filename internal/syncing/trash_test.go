package syncing

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"syncwarden/internal/backup"
	"syncwarden/internal/storage"
	"syncwarden/internal/vault"
)

type trashMemory struct {
	*memoryVault
	trash          map[string]bool
	moves          int
	readErr        error
	clearOnRefresh bool
}

func (m *trashMemory) ListTrash(_ context.Context, refresh bool) (map[string]bool, error) {
	if refresh && m.clearOnRefresh {
		clear(m.trash)
	}
	return m.trash, m.readErr
}

func (m *trashMemory) MoveToTrash(_ context.Context, items []vault.Object) ([]string, error) {
	var confirmed []string
	for _, item := range items {
		id := vault.Text(item["id"])
		m.trashItem(id)
		confirmed = append(confirmed, id)
		m.moves++
	}
	return confirmed, nil
}

func (m *trashMemory) trashItem(id string) {
	for i, item := range m.data.Items {
		if item["id"] == id {
			m.trash[id] = true
			m.data.Items = append(m.data.Items[:i], m.data.Items[i+1:]...)
			return
		}
	}
}

func trashFixture(t *testing.T, b []vault.Object) (*Synchronizer, []*trashMemory) {
	t.Helper()
	s, clients := linkFixture(t, []vault.Object{note("a", "baseline")}, b)
	s.Config.Sync.PropagateEdits = false
	s.Config.Sync.PropagateDeletions = true
	s.Config.Backup = storage.Backup{Directory: t.TempDir(), Password: "fixture backup", Rules: []storage.Rule{{Period: "daily", Keep: 7}}}
	wrapped := []*trashMemory{{memoryVault: clients[0], trash: map[string]bool{}}, {memoryVault: clients[1], trash: map[string]bool{}}}
	s.Factory = func(account storage.Account, _ string, _ storage.Sync) vault.Client {
		if account.ClientID == "A" {
			return wrapped[0]
		}
		return wrapped[1]
	}
	return s, wrapped
}

func TestPropagateDeletionRequiresTrashEvidenceAndFreshBackup(t *testing.T) {
	s, clients := trashFixture(t, []vault.Object{})
	ctx := context.Background()
	initial := syncLinks(t, s)
	role := EndpointRoles(s.Config)[1]
	if len(clients[1].data.Items) != 1 {
		t.Fatal("expected a linked copy")
	}
	id := vault.Text(clients[1].data.Items[0]["id"])
	clients[0].trashItem("a")
	preview, err := s.Preview(ctx)
	if err != nil || preview.PlannedTrash != 1 || preview.TrashedItems != 0 || clients[1].moves != 0 ||
		preview.Actions[0].Action != "trash" {
		t.Fatalf("preview failed to report a deletion without writing: %+v %v", preview, err)
	}
	run := syncLinks(t, s)
	if run.TrashedItems != 1 || !run.BackupCreated || run.BackupPaths[role] == initial.BackupPaths[role] ||
		!clients[1].trash[id] || len(clients[1].data.Items) != 0 {
		t.Fatalf("expected a verified pre-delete capture and a soft delete: %+v", run)
	}
	saved, err := backup.Read(run.BackupPaths[role], s.Config.Backup.Password)
	if err != nil || len(saved.Items) != 1 || saved.Items[0]["id"] != id {
		t.Fatalf("fresh backup did not contain the destination copy: %+v %v", saved, err)
	}
	delete(clients[0].trash, "a")
	if repeat := syncLinks(t, s); repeat.TrashedItems != 0 || repeat.AddedItems != 0 || !clients[1].trash[id] {
		t.Fatalf("emptying Trash was propagated: %+v", repeat)
	}
	clients[0].data.Items = []vault.Object{note("a", "baseline")}
	if restored := syncLinks(t, s); restored.TrashedItems != 0 || len(restored.Conflicts) != 1 || len(clients[0].data.Items) != 1 {
		t.Fatalf("restored copy should be preserved: %+v", restored)
	}
}

func TestPropagateDeletionPreservesUncertainCopies(t *testing.T) {
	for _, test := range []string{"edit", "missing", "unreadable Trash", "backup failure", "Trash changed during backup", "disabled"} {
		t.Run(test, func(t *testing.T) {
			s, clients := trashFixture(t, []vault.Object{note("b", "baseline")})
			syncLinks(t, s)
			clients[0].trashItem("a")
			switch test {
			case "edit":
				clients[1].data.Items[0]["notes"] = "new change"
			case "missing":
				delete(clients[0].trash, "a")
			case "unreadable Trash":
				clients[0].readErr = errors.New("unavailable")
			case "Trash changed during backup":
				clients[0].clearOnRefresh = true
			case "backup failure":
				path := filepath.Join(t.TempDir(), "not-a-directory")
				if err := os.WriteFile(path, nil, 0600); err != nil {
					t.Fatal(err)
				}
				s.Config.Backup.Directory = path
			case "disabled":
				s.Config.Sync.PropagateDeletions = false
			}
			report, err := s.Do(context.Background(), false, false)
			if clients[1].moves != 0 || len(clients[1].data.Items) != 1 || report.TrashedItems != 0 {
				t.Fatalf("unsafe deletion for %s: %+v %v", test, report, err)
			}
			if test == "edit" && (err != nil || len(report.Conflicts) != 1) {
				t.Fatalf("expected a deletion-versus-edit conflict: %+v %v", report, err)
			}
			if (test == "unreadable Trash" || test == "backup failure" || test == "Trash changed during backup") && err == nil {
				t.Fatal("expected a failed safety check")
			}
		})
	}
}
