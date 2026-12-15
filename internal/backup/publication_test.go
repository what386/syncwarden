package backup

import (
	"bytes"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
)

func TestCopyArchivePublishesOnlyVerifiedTransfers(t *testing.T) {
	staged := filepath.Join(t.TempDir(), "encrypted")
	data := []byte("fixture archive bytes")
	if err := os.WriteFile(staged, data, 0600); err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	destination := filepath.Join(directory, "complete.swb")
	wrong := sha256.Sum256([]byte("different bytes"))
	if err := copyArchive(staged, destination, wrong[:]); err == nil {
		t.Fatal("published an archive with a mismatched transfer digest")
	}
	if entries, err := os.ReadDir(directory); err != nil || len(entries) != 0 {
		t.Fatalf("failed copy left output behind: %v, %v", entries, err)
	}
	digest := sha256.Sum256(data)
	if err := copyArchive(staged, destination, digest[:]); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(destination); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("published bytes differ from the staged archive: %v", err)
	}
}
