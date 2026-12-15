package webui

import (
	"testing"
	"time"

	"syncwarden/internal/backup"
)

func TestStorageSharesCoverTotalWithoutGaps(t *testing.T) {
	vaults := []backupVault{{Name: "Cloud", Bytes: 600}, {Name: "Empty"}, {Name: "Local", Bytes: 400}}
	shares := storageShares(vaults, 1000)
	if len(shares) != 2 || shares[0].Name != "Cloud" || shares[0].Width != 60 ||
		shares[1].Name != "Local" || shares[1].X != 60 || shares[1].Width != 40 ||
		shares[0].Color == shares[1].Color {
		t.Fatalf("expected two distinct segments covering all storage: %+v", shares)
	}
}

func TestBackupMetricsUseRecordedEvidence(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	history := backup.History{
		Schedule: []backup.ScheduleChange{{At: now.AddDate(0, 0, -7), Cadence: "daily", Roles: []string{"cloud"}}},
		Captures: []backup.CaptureResult{
			{At: now.AddDate(0, 0, -1), Saved: []string{"cloud"}},
			{At: now.AddDate(0, 0, -2), Failed: []string{"cloud"}},
		},
		Storage: []backup.StorageSample{
			{At: now.AddDate(0, 0, -8), Bytes: 100},
			{At: now.AddDate(0, 0, -4), Bytes: 300},
			{At: now.AddDate(0, 0, -1), Bytes: 200, Pruned: 1},
		},
	}
	rows := backupHealth([]backupVault{{Role: "cloud", Configured: true}}, history, now)
	days := rows[0].Days
	if days[0].State != "No data" || days[10].State != "Missed" || days[11].State != "Failed" ||
		days[12].State != "Successful" || days[13].State != "No data" {
		t.Fatalf("incorrect chart states: %+v", days)
	}
	trend := storageTrend(history.Storage, backup.StorageSample{At: now, Bytes: 200}, 7)
	if trend.Growth != "+100 B" || trend.Line == "" || !trend.Points[2].Pruned {
		t.Fatalf("expected a measured storage baseline and prune marker: %+v", trend)
	}
	if unmeasured := storageTrend(history.Storage, backup.StorageSample{At: now, Bytes: 200}, 30); unmeasured.Growth != "" {
		t.Fatal("growth should not be inferred without a historical baseline")
	}
}
