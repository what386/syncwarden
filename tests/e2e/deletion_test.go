//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"syncwarden/internal/backup"
	"syncwarden/internal/storage"
	"syncwarden/internal/syncing"
	"syncwarden/internal/vault"
)

func (a *account) trash() map[string]vault.Object {
	a.e.t.Helper()
	a.fixtureCommand(nil, "sync", "--force")
	var items []vault.Object
	if err := vault.Decode(a.fixtureCommand(nil, "list", "items", "--trash"), &items); err != nil {
		a.e.t.Fatal(err)
	}
	result := make(map[string]vault.Object, len(items))
	for _, item := range items {
		id := vault.Text(item["id"])
		if id == "" || vault.Text(item["deletedDate"]) == "" {
			a.e.t.Fatal("Trash inventory did not return an item ID and deletion timestamp")
		}
		result[id] = item
	}
	return result
}

func TestDisposableVaultDeletionPropagation(t *testing.T) {
	t.Parallel()
	e := newEnvironment(t)
	source, second, third := e.account("trash-source"), e.account("trash-second"), e.account("trash-third")
	cfg, err := storage.Load(e.config(source, second, third))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Sync.PropagateDeletions = true
	cfg.Backup.Rules = []storage.Rule{{Period: "daily", Keep: 7}}
	s := syncing.NewSynchronizer(cfg, nil)
	clock := time.Now()
	s.Now = func() time.Time { return clock.UTC().Truncate(24 * time.Hour).Add(time.Hour + time.Since(clock)) }
	ctx := context.Background()

	const removed, edited, missing = "Retired login", "Edited login", "Missing login"
	login := func(name string) vault.Object {
		return vault.Object{"type": 1, "name": name, "login": vault.Object{"username": "fixture", "password": "original fixture password"}}
	}
	retired := create(t, source, login(removed))
	editedSource := create(t, source, login(edited))
	missingSource := create(t, source, login(missing))
	const sentinel = "Unrelated login"
	create(t, third, login(sentinel))
	file := filepath.Join(e.root, "recovery-code.bin")
	code := []byte("synthetic recovery code\x00\xff")
	if err := os.WriteFile(file, code, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := source.cli.Upload(ctx, vault.Text(retired["id"]), file); err != nil {
		t.Fatal(err)
	}
	initial, err := s.Do(ctx, false, false)
	if err != nil || initial.AddedItems != 8 || initial.AddedAttachments != 2 || !initial.BackupCreated || s.BackupDue() {
		t.Fatalf("establish copies across the three vaults and capture the scheduled backup: %+v, %v", initial, err)
	}
	destinations := []*account{second, third}
	copies := make([]vault.Object, len(destinations))
	for i, a := range destinations {
		snapshot := a.snapshot()
		if len(snapshot.Items) != 4 {
			t.Fatalf("expected four active items in destination %d, got %d", i+1, len(snapshot.Items))
		}
		copies[i] = find(t, snapshot, removed)
	}
	thirdEdit := find(t, third.snapshot(), edited)
	editFixtureItem(t, third, thirdEdit, func(item vault.Object) {
		vault.Obj(item["login"])["password"] = "new local fixture password"
	})
	for _, item := range []vault.Object{retired, editedSource, missingSource} {
		source.fixtureCommand(nil, "delete", "item", vault.Text(item["id"]))
	}
	source.fixtureCommand(nil, "delete", "item", vault.Text(missingSource["id"]), "--permanent")

	assertActiveCopies := func(t *testing.T) {
		t.Helper()
		for i, a := range destinations {
			if active := find(t, a.snapshot(), removed); active["id"] != copies[i]["id"] {
				t.Fatalf("destination %d lost its original active copy", i+1)
			}
			if len(a.trash()) != 0 {
				t.Fatalf("destination %d Trash changed before an approved sync", i+1)
			}
		}
	}

	e.scenario("preview shows only the confirmed unedited copies", func(t *testing.T) {
		preview, err := s.Preview(ctx)
		if err != nil || preview.PlannedTrash != 2 || preview.PlannedItems != 0 || preview.BackupCreated ||
			preview.TrashedItems != 0 || len(preview.Conflicts) != 1 || preview.Conflicts[0].Name != edited {
			t.Fatalf("unexpected preview: %+v, %v", preview, err)
		}
		assertActiveCopies(t)
	})

	e.scenario("failed backup leaves all copies active", func(t *testing.T) {
		broken := cfg
		broken.Backup.Directory = file
		report, err := syncing.NewSynchronizer(broken, nil).Do(ctx, false, false)
		if err == nil || report.Stage != "backup" || report.TrashedItems != 0 || report.BackupCreated {
			t.Fatalf("expected backup failure before any deletion: %+v, %v", report, err)
		}
		assertActiveCopies(t)
	})

	e.scenario("soft deletes both copies and retains a fresh recoverable archive", func(t *testing.T) {
		report, err := s.Do(ctx, false, false)
		if err != nil || report.TrashedItems != 2 || !report.BackupCreated || report.AddedItems != 0 || len(report.Conflicts) != 1 {
			t.Fatalf("unexpected synchronization: %+v, %v", report, err)
		}
		roles := syncing.EndpointRoles(cfg)
		for i, a := range destinations {
			id := vault.Text(copies[i]["id"])
			active := a.snapshot()
			if count(active, removed) != 0 || len(active.Items) != 3 {
				t.Fatalf("destination %d has unexpected active items", i+1)
			}
			trash := a.trash()
			if len(trash) != 1 || trash[id] == nil {
				t.Fatalf("destination %d did not move the original ID to Trash", i+1)
			}
			find(t, active, missing)
			find(t, active, sentinel)
			role := roles[i+1]
			if report.BackupPaths[role] == initial.BackupPaths[role] {
				t.Fatal("deletion reused the scheduled backup from before the copy existed")
			}
			archive, err := backup.Read(report.BackupPaths[role], cfg.Backup.Password)
			if err != nil {
				t.Fatal(err)
			}
			if saved := find(t, archive, removed); saved["id"] != id ||
				vault.Obj(saved["login"])["password"] != "original fixture password" ||
				len(archive.AttachmentData) != 1 || !bytes.Equal(archive.AttachmentData[0].Data, code) {
				t.Fatal("pre-delete backup lost the original login or recovery attachment")
			}
		}
		unedited := find(t, second.snapshot(), edited)
		changed := find(t, third.snapshot(), edited)
		if changed["id"] != thirdEdit["id"] || vault.Obj(changed["login"])["password"] != "new local fixture password" ||
			vault.Obj(unedited["login"])["password"] != "original fixture password" {
			t.Fatal("deletion versus edit changed one of the live versions")
		}
	})

	e.scenario("purging the source Trash never purges the linked copies", func(t *testing.T) {
		source.fixtureCommand(nil, "delete", "item", vault.Text(retired["id"]), "--permanent")
		report, err := s.Do(ctx, false, false)
		if err != nil || report.TrashedItems != 0 || report.AddedItems != 0 || count(source.snapshot(), removed) != 0 {
			t.Fatalf("purging caused more writes: %+v, %v", report, err)
		}
		for i, a := range destinations {
			if a.trash()[vault.Text(copies[i]["id"])] == nil {
				t.Fatalf("destination %d lost its recoverable copy", i+1)
			}
		}
	})
}
