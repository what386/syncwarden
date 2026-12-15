package backup

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"syncwarden/internal/storage"
)

type RecoveryPoint struct {
	ID       string
	Created  time.Time
	Archives []Record
	Expected int
	Latest   bool
}

func setID(set SnapshotSet) string {
	names := make([]string, 0, len(set.Archives))
	for _, name := range set.Archives {
		names = append(names, name)
	}
	slices.Sort(names)
	hash := sha256.Sum256([]byte(strings.Join(names, "\n")))
	return hex.EncodeToString(hash[:16])
}

func saveRecoveryPoint(directory string, set SnapshotSet, data []byte) error {
	return storage.AtomicWrite(filepath.Join(directory, ".sets", setID(set)+".json"), data)
}

// RecoveryPoints uses saved membership. Archives without a manifest remain
// individually downloadable as recovery points with unknown set membership.
func RecoveryPoints(directory string, archives []Record) ([]RecoveryPoint, error) {
	byName := make(map[string]Record, len(archives))
	for _, archive := range archives {
		byName[filepath.Base(archive.Path)] = archive
	}
	var latest SnapshotSet
	if data, err := os.ReadFile(filepath.Join(directory, "last-backup.json")); err == nil {
		_ = json.Unmarshal(data, &latest)
	}
	latestID := ""
	if latest.Version == 1 && len(latest.Archives) > 0 {
		latestID = setID(latest)
	}
	var points []RecoveryPoint
	used := make(map[string]bool)
	add := func(set SnapshotSet, id string) {
		if set.Version != 1 || set.Created.IsZero() || len(set.Archives) == 0 {
			return
		}
		point := RecoveryPoint{ID: id, Created: set.Created, Expected: len(set.Archives), Latest: id == latestID}
		for role, name := range set.Archives {
			if archive, ok := byName[name]; ok && archive.Role == role && !used[name] {
				point.Archives = append(point.Archives, archive)
				used[name] = true
			}
		}
		if len(point.Archives) == 0 {
			return
		}
		slices.SortFunc(point.Archives, func(a, b Record) int { return strings.Compare(a.Role, b.Role) })
		points = append(points, point)
	}
	add(latest, latestID)
	entries, listErr := os.ReadDir(filepath.Join(directory, ".sets"))
	if os.IsNotExist(listErr) {
		listErr = nil
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(directory, ".sets", entry.Name()))
		if err != nil {
			continue
		}
		var set SnapshotSet
		if json.Unmarshal(data, &set) != nil {
			continue
		}
		if id := setID(set); entry.Name() == id+".json" && id != latestID {
			add(set, id)
		}
	}
	for _, archive := range archives {
		if !used[filepath.Base(archive.Path)] {
			points = append(points, RecoveryPoint{ID: filepath.Base(archive.Path), Created: archive.Created, Archives: []Record{archive}})
		}
	}
	slices.SortFunc(points, func(a, b RecoveryPoint) int {
		if order := b.Created.Compare(a.Created); order != 0 {
			return order
		}
		return strings.Compare(a.ID, b.ID)
	})
	return points, listErr
}
