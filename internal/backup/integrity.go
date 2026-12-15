package backup

import (
	"os"
	"path/filepath"
	"time"
)

// CheckArchive authenticates an on-disk archive and describes the file that
// was checked. A zero result means the file could not be inspected.
func CheckArchive(path, password string, at time.Time) (Verification, error) {
	expected, err := os.Lstat(path)
	if err != nil {
		return Verification{}, err
	}
	if !expected.Mode().IsRegular() {
		return Verification{}, os.ErrInvalid
	}
	file, err := os.Open(path)
	if err != nil {
		return Verification{}, err
	}
	info, err := file.Stat()
	if err != nil || !os.SameFile(expected, info) {
		file.Close()
		return Verification{}, os.ErrInvalid
	}
	err = VerifyFile(file, password)
	return Verification{At: at.UTC(), Modified: info.ModTime(), Size: info.Size(), OK: err == nil}, err
}

// VerifyRetained checks retained archives lacking a result for their current
// file metadata. Unchanged files reuse their recorded results.
func VerifyRetained(directory, metadata, password string, at time.Time) error {
	archives, err := Archives(directory)
	if err != nil {
		return err
	}
	history, err := ReadHistory(metadata)
	if err != nil {
		return err
	}
	results := make(map[string]Verification)
	retained := make(map[string]bool, len(archives))
	for _, archive := range archives {
		name := filepath.Base(archive.Path)
		retained[name] = true
		if _, known := history.ArchiveVerification(archive); known {
			continue
		}
		result, _ := CheckArchive(archive.Path, password, at)
		if !result.At.IsZero() {
			results[name] = result
		}
	}
	var removed []string
	for name := range history.Verifications {
		if !retained[name] {
			removed = append(removed, name)
		}
	}
	if len(results) == 0 && len(removed) == 0 {
		return nil
	}
	return updateHistory(metadata, func(history *History) bool {
		for _, name := range removed {
			delete(history.Verifications, name)
		}
		for name, result := range results {
			history.setVerification(name, result)
		}
		return true
	})
}
