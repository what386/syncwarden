package storage

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAtomicWriteKeepsPathAndCause(t *testing.T) {
	root := t.TempDir()
	block := filepath.Join(root, "file")
	if err := os.WriteFile(block, []byte("block directory"), 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(block, "output")
	err := AtomicWrite(path, []byte("data"))
	var cause *os.PathError
	if err == nil || !strings.Contains(err.Error(), path) || !errors.As(err, &cause) {
		t.Fatalf("filesystem cause lost: %v", err)
	}
}
