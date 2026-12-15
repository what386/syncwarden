//go:build e2e

package e2e

import (
	"context"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"syncwarden/internal/services"
	"syncwarden/internal/storage"
	"syncwarden/internal/syncing"
	"syncwarden/internal/vault"
)

func TestDisposableVaultRestore(t *testing.T) {
	t.Parallel()
	e := newEnvironment(t)
	source, dest := e.account("restore-source"), e.account("restore-destination")
	seedVault(t, dest)
	create(t, dest, vault.Object{"type": 2, "name": "Destination sentinel", "secureNote": vault.Object{"type": 0}, "notes": "preserve me"})
	configPath := e.config(source, dest)
	configured, err := storage.Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	original := dest.snapshot()
	if _, err := vault.Collect(ctx, original, dest.cli, filepath.Join(e.root, "restore-original")); err != nil {
		t.Fatal(err)
	}
	report, err := syncing.NewSynchronizer(configured, nil).Capture(ctx)
	if err != nil || !report.BackupCreated {
		t.Fatalf("capture restore archive: %+v, %v", report, err)
	}
	role := syncing.EndpointRoles(configured)[1]
	path := report.BackupPaths[role]
	archive := filepath.Base(path)
	service := services.New(t.Context(), configPath, log.New(io.Discard, "", 0))
	sentinel := find(t, original, "Destination sentinel")
	editFixtureItem(t, dest, sentinel, func(item vault.Object) { item["notes"] = "newer than the backup" })
	for _, item := range original.Items {
		if item["id"] != sentinel["id"] {
			id := vault.Text(item["id"])
			dest.fixtureCommand(nil, "delete", "item", id)
			dest.fixtureCommand(nil, "delete", "item", id, "--permanent")
		}
	}
	for _, folder := range original.Folders {
		dest.fixtureCommand(nil, "delete", "folder", folder.ID)
	}
	assertOnlySentinel := func() {
		t.Helper()
		active := dest.snapshot()
		if len(active.Items) != 1 || len(active.Folders) != 0 || active.Items[0]["id"] != sentinel["id"] ||
			active.Items[0]["notes"] != "newer than the backup" {
			t.Fatal("restore preview or failed confirmation changed the destination")
		}
	}
	assertOnlySentinel()

	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 {
		t.Fatalf("read encrypted archive: %v", err)
	}
	if err := os.WriteFile(path, data[:len(data)-1], 0600); err != nil {
		t.Fatal(err)
	}
	if _, approval, err := service.PreviewRestore(ctx, archive, role); err == nil || approval != "" {
		t.Fatal("truncated archive received restore approval")
	}
	assertOnlySentinel()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}

	preview, approval, err := service.PreviewRestore(ctx, archive, role)
	if err != nil || approval == "" || preview.Items != len(original.Items)-1 || preview.Passkeys == 0 ||
		preview.Attachments == 0 || !slices.Equal(preview.Review, []string{"Destination sentinel"}) {
		t.Fatalf("unexpected restore preview: %+v, %v", preview, err)
	}
	assertOnlySentinel()
	newerNote := create(t, dest, vault.Object{"type": 2, "name": "Secure note", "notes": "created after preview",
		"secureNote": vault.Object{"type": 0}})
	if report, err := service.Restore(archive, role, approval); err == nil || report.Stage != "plan" || report.AddedItems != 0 {
		t.Fatalf("stale restore confirmation was not rejected: %+v, %v", report, err)
	}
	active := dest.snapshot()
	if len(active.Items) != 2 || find(t, active, "Secure note")["id"] != newerNote["id"] {
		t.Fatal("stale confirmation changed the live vault")
	}
	if _, err := service.Restore(archive, role, approval); !errors.Is(err, services.ErrRestoreApproval) {
		t.Fatalf("stale restore approval was reusable: %v", err)
	}
	dest.fixtureCommand(nil, "delete", "item", vault.Text(newerNote["id"]))
	_, approval, err = service.PreviewRestore(ctx, archive, role)
	if err != nil || approval == "" {
		t.Fatalf("refresh restore preview: %v", err)
	}
	report, err = service.Restore(archive, role, approval)
	if err != nil || report.AddedItems != preview.Items || report.AddedPasskeys != preview.Passkeys ||
		report.AddedAttachments != preview.Attachments {
		t.Fatalf("confirmed restore failed: %+v, %v", report, err)
	}
	restored := dest.snapshot()
	if len(restored.Items) != len(original.Items) || len(restored.Folders) != len(original.Folders) ||
		find(t, restored, "Destination sentinel")["id"] != sentinel["id"] {
		t.Fatal("restore did not preserve the expected inventory and the sentinel ID")
	}
	if _, err := vault.Collect(ctx, restored, dest.cli, filepath.Join(e.root, "restore-readback")); err != nil {
		t.Fatal(err)
	}
	sentinel["notes"] = "newer than the backup"
	for _, pair := range [][2]vault.Vault{{original, restored}, {restored, original}} {
		plan, err := vault.BuildPlan(pair[0], pair[1], 0)
		if err != nil || len(plan.Items) != 0 || len(plan.Folders) != 0 || len(plan.Attachments) != 0 {
			t.Fatalf("restored vault differs from the expected contents: %+v, %v", plan, err)
		}
	}
}
