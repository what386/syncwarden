package storage

import (
	"fmt"
	"os"
	"path/filepath"
)

// MakeTempDir creates a private work directory for an operation.
func (s Sync) MakeTempDir(prefix string) (string, error) {
	var parent string
	if s.StateDir != "" {
		parent = filepath.Join(s.StateDir, "temp")
		if err := os.MkdirAll(parent, 0700); err != nil {
			return "", err
		}
	}
	return os.MkdirTemp(parent, prefix)
}

// AtomicWrite replaces a file with fully written private data.
func AtomicWrite(path string, data []byte) error {
	return atomicWrite(path, data, os.Rename)
}

// atomicCreate publishes a new file only if the destination does not exist.
func atomicCreate(path string, data []byte) error {
	return atomicWrite(path, data, os.Link)
}

func atomicWrite(path string, data []byte, publish func(string, string) error) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("create output directory %q: %w", path, err)
	}
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-")
	if err != nil {
		return fmt.Errorf("create private output %q: %w", path, err)
	}
	name := f.Name()
	defer os.Remove(name)
	defer f.Close()
	if _, err = f.Write(data); err != nil {
		return fmt.Errorf("write output %q: %w", path, err)
	}
	if err = f.Sync(); err != nil {
		return fmt.Errorf("flush output %q: %w", path, err)
	}
	if err = f.Close(); err != nil {
		return fmt.Errorf("close output %q: %w", path, err)
	}
	if err = publish(name, path); err != nil {
		return fmt.Errorf("publish output %q: %w", path, err)
	}
	return SyncParent(path)
}

// SyncParent flushes the directory containing a published file.
func SyncParent(path string) error {
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("open parent directory for %q: %w", path, err)
	}
	defer dir.Close()
	if err := dir.Sync(); err != nil {
		return fmt.Errorf("flush parent directory for %q: %w", path, err)
	}
	return nil
}
