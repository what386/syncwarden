package syncing

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"syncwarden/internal/backup"
	"syncwarden/internal/vault"
)

func TestRestorePreviewsAndAddsMissingItemsWithoutEditingExistingOnes(t *testing.T) {
	s, source, destination := fixture(t)
	ctx := context.Background()
	archived, err := source.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	archived.Items = append(archived.Items, note("old-note", "old value"))
	archived.Items[1]["name"] = destination.data.Items[0]["name"]
	files, err := vault.Collect(ctx, archived, source, filepath.Join(t.TempDir(), "files"))
	if err != nil {
		t.Fatal(err)
	}
	roles := EndpointRoles(s.Config)
	path, err := backup.WriteFiles(archived, files, s.Config.Backup.Directory, s.Config.Backup.Password, roles[0], s.Now())
	if err != nil {
		t.Fatal(err)
	}
	run := func(stamp string) (RestorePreview, Report, error) {
		t.Helper()
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		return s.RestoreArchive(ctx, f, roles[1], stamp)
	}

	preview, _, err := run("")
	if err != nil || preview.Items != 1 || preview.Attachments != 1 || preview.Passkeys != 1 ||
		len(preview.Review) != 1 || destination.writes != 0 {
		t.Fatalf("preview did not separate recoverable items and overlaps: %+v %v", preview, err)
	}
	concurrent := vault.Clone(archived.Items[0])
	concurrent["folderId"] = nil
	destination.data.Items = append(destination.data.Items, concurrent)
	if _, _, err := run(preview.Stamp); !errors.Is(err, ErrRestoreChanged) || destination.writes != 0 {
		t.Fatalf("a stale preview changed the destination: %v", err)
	}
	destination.data.Items = destination.data.Items[:1]
	_, result, err := run(preview.Stamp)
	if err != nil || result.AddedItems != 1 || result.AddedFolders != 1 ||
		result.AddedAttachments != 1 || result.AddedPasskeys != 1 || len(destination.data.Items) != 2 {
		t.Fatalf("unexpected restore result: %+v %v", result, err)
	}
	if destination.data.Items[0]["notes"] != "preserve" || len(destination.blobs) != 1 {
		t.Fatal("restore changed an existing item or lost the recovered attachment")
	}
	repeat, _, err := run("")
	if err != nil || repeat.Items != 0 || repeat.Attachments != 0 {
		t.Fatalf("a retry planned duplicate writes: %+v %v", repeat, err)
	}
}
