package backup

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"syncwarden/internal/storage"
)

type StorageSample struct {
	At               time.Time
	Bytes            int64
	Archives, Pruned int
}

type CaptureResult struct {
	At            time.Time
	Saved, Failed []string
}

type ScheduleChange struct {
	At      time.Time
	Cadence string
	Roles   []string
}

type History struct {
	Storage       []StorageSample
	Captures      []CaptureResult
	Schedule      []ScheduleChange
	Verifications map[string]Verification `json:",omitempty"`
}

type Verification struct {
	At, Modified time.Time
	Size         int64
	OK           bool
}

func (h History) ArchiveVerification(archive Record) (Verification, bool) {
	result, ok := h.Verifications[filepath.Base(archive.Path)]
	return result, ok && result.Size == archive.Size && result.Modified.Equal(archive.Modified)
}

func RecordVerification(directory, name string, result Verification) error {
	return updateHistory(directory, func(history *History) bool {
		history.setVerification(name, result)
		return true
	})
}

func (h *History) setVerification(name string, result Verification) {
	if h.Verifications == nil {
		h.Verifications = make(map[string]Verification)
	}
	h.Verifications[name] = result
}

var historyMu sync.Mutex

func ReadHistory(directory string) (History, error) {
	var history History
	if directory == "" {
		return history, nil
	}
	data, err := os.ReadFile(filepath.Join(directory, "backup-history.json"))
	if errors.Is(err, os.ErrNotExist) {
		return history, nil
	}
	if err != nil {
		return history, err
	}
	if err := json.Unmarshal(data, &history); err != nil {
		return History{}, err
	}
	return history, nil
}

func updateHistory(directory string, update func(*History) bool) error {
	historyMu.Lock()
	defer historyMu.Unlock()
	history, err := ReadHistory(directory)
	if err != nil || !update(&history) {
		return err
	}
	data, err := json.Marshal(history)
	if err != nil {
		return err
	}
	return storage.AtomicWrite(filepath.Join(directory, "backup-history.json"), data)
}

// MeasureStorage records actual retained bytes at a point in time.
func MeasureStorage(directory, metadata string, at time.Time, pruned int) error {
	archives, err := Archives(directory)
	if err != nil {
		return err
	}
	sample := StorageSample{At: at.UTC(), Archives: len(archives), Pruned: pruned}
	for _, archive := range archives {
		sample.Bytes += archive.Size
	}
	return updateHistory(metadata, func(history *History) bool {
		n := len(history.Storage)
		if n > 0 {
			last := history.Storage[n-1]
			if sample.At.Before(last.At) {
				sample.At = last.At
			}
			if last.Bytes == sample.Bytes && last.Archives == sample.Archives && pruned == 0 {
				return false
			}
		}
		history.Storage = append(history.Storage, sample)
		cutoff := sample.At.AddDate(0, 0, -90)
		i := 0
		for i+1 < len(history.Storage) && !history.Storage[i+1].At.After(cutoff) {
			i++
		}
		history.Storage = history.Storage[i:]
		return true
	})
}

func RecordCapture(directory string, result CaptureResult) error {
	return updateHistory(directory, func(history *History) bool {
		history.Captures = append(history.Captures, result)
		cutoff := result.At.AddDate(0, 0, -45)
		history.Captures = slices.DeleteFunc(history.Captures, func(entry CaptureResult) bool { return entry.At.Before(cutoff) })
		return true
	})
}

func RecordSchedule(directory, cadence string, roles []string, at time.Time) error {
	if directory == "" {
		return nil
	}
	if cadence != "" {
		if err := os.MkdirAll(directory, 0700); err != nil {
			return err
		}
	} else if _, err := os.Stat(directory); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	roles = slices.Clone(roles)
	slices.Sort(roles)
	return updateHistory(directory, func(history *History) bool {
		n := len(history.Schedule)
		if n > 0 {
			last := history.Schedule[n-1]
			if last.Cadence == cadence && slices.Equal(last.Roles, roles) {
				return false
			}
		} else if cadence == "" {
			return false
		}
		history.Schedule = append(history.Schedule, ScheduleChange{At: at.UTC(), Cadence: cadence, Roles: roles})
		cutoff := at.AddDate(0, 0, -45)
		i := 0
		for i+1 < len(history.Schedule) && !history.Schedule[i+1].At.After(cutoff) {
			i++
		}
		history.Schedule = history.Schedule[i:]
		return true
	})
}
