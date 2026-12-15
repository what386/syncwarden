package backup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRecoveryPointsAndStorageSurvivePruning(t *testing.T) {
	root, metadata := t.TempDir(), t.TempDir()
	first := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	second := first.AddDate(0, 0, 1)
	a, b := "endpoint-"+strings.Repeat("a", 32), "endpoint-"+strings.Repeat("b", 32)
	oldA, oldB := archive(t, root, a, first), archive(t, root, b, first.Add(time.Second))
	if err := SaveSet(root, metadata, "fixture", map[string]string{a: oldA, b: oldB}, first); err != nil {
		t.Fatal(err)
	}
	if err := MeasureStorage(root, metadata, first, 0); err != nil {
		t.Fatal(err)
	}
	newA, newB := archive(t, root, a, second), archive(t, root, b, second.Add(time.Second))
	if err := SaveSet(root, metadata, "fixture", map[string]string{a: newA, b: newB}, second); err != nil {
		t.Fatal(err)
	}
	if err := MeasureStorage(root, metadata, second, 0); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(oldA); err != nil {
		t.Fatal(err)
	}
	if err := MeasureStorage(root, metadata, second.Add(time.Minute), 1); err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{"last-backup.json", "backup-history.json", ".sets"} {
		if _, err := os.Stat(filepath.Join(root, name)); !os.IsNotExist(err) {
			t.Fatalf("archive directory contains metadata %q: %v", name, err)
		}
	}
	records, err := Archives(root)
	if err != nil {
		t.Fatal(err)
	}
	points, err := RecoveryPoints(metadata, records)
	if err != nil || len(points) != 2 || !points[0].Latest || len(points[0].Archives) != 2 ||
		points[1].Latest || points[1].Expected != 2 || len(points[1].Archives) != 1 {
		t.Fatalf("lost the saved set membership after pruning: %+v (%v)", points, err)
	}
	history, err := ReadHistory(metadata)
	if err != nil || len(history.Storage) != 3 || history.Storage[0].Bytes != 14 ||
		history.Storage[1].Bytes != 28 || history.Storage[2].Bytes != 21 || history.Storage[2].Pruned != 1 {
		t.Fatalf("storage samples should retain real measurements before and after pruning: %+v (%v)", history.Storage, err)
	}
}
