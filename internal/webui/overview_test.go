package webui

import (
	"strings"
	"testing"
	"time"

	"syncwarden/internal/backup"
	"syncwarden/internal/services"
	"syncwarden/internal/syncing"
)

func TestOverviewUsesRecordedMeasurements(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	recent := now.Add(-time.Hour)
	old := now.AddDate(0, 0, -7)
	roles := []dashboardEndpoint{{Name: "Cloud", BackupRole: "cloud"}, {Name: "Local", BackupRole: "local"}}
	runs := []services.RunSummary{
		{Kind: "Conflict resolution", Finished: recent, Status: "error", Updates: 2,
			Directions: []syncing.TransferDirection{{From: "cloud", To: "local", Items: 2}}},
		{Kind: "Manual sync", Finished: recent, Status: "success", Duration: 2, Items: 3, Folders: 1},
		{Kind: "Automatic sync", Finished: old, Status: "success", Duration: 4, Items: 100},
	}
	checks := []services.RevisionCheck{
		{Finished: recent, Samples: []services.RevisionSample{{OK: true}}},
		{Finished: recent, Samples: []services.RevisionSample{{OK: false}}},
		{Finished: old, Samples: []services.RevisionSample{{OK: true}}},
	}
	archives := []backup.Record{
		{Role: "cloud", Created: recent, Size: 1024},
		{Role: "local", Created: old, Size: 1024},
	}

	var metrics overviewMetrics
	metrics.loadSync(runs, checks, now)
	metrics.loadTransfers(runs, roles, now)
	metrics.loadArchives(archives, roles, now)
	if metrics.CheckRate != "50.0%" || len(metrics.CheckHealth) != healthIntervals ||
		metrics.SyncLatest != "2.0 s" || metrics.SyncAverage != "3.0 s" {
		t.Fatalf("incorrect check or sync chart values: %+v", metrics)
	}
	if metrics.TodayItems != 5 || metrics.TransferPlot.Scale.Max != 6 || metrics.Transfers.Folders != 1 ||
		len(metrics.Directions) != 1 || metrics.Directions[0] != (transferDirection{"Cloud", "Local", 2}) {
		t.Fatalf("incorrect transfer statistics: %+v", metrics)
	}
	if metrics.ArchiveCount != 2 || metrics.ArchiveStorage != "2.0 KiB" ||
		metrics.ArchiveCoverage[0].Days[13].State != "success" || metrics.ArchiveCoverage[1].Days[13].State != "" {
		t.Fatalf("incorrect archive coverage: %+v", metrics)
	}
}

func TestOverviewAggregatesAllChecksAcrossTheDay(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	success := []services.RevisionSample{{OK: true}}
	checks := []services.RevisionCheck{{Finished: now.Add(time.Second), Samples: success}}
	for i := range 90 {
		checks = append(checks, services.RevisionCheck{Finished: now.Add(-time.Duration(i) * time.Second), Samples: success})
	}
	checks = append(checks,
		services.RevisionCheck{Finished: now.Add(-historyWindow)},
		services.RevisionCheck{Finished: now.Add(-historyWindow - time.Second), Samples: success},
	)
	var metrics overviewMetrics
	metrics.loadSync(nil, checks, now)
	if len(metrics.CheckHealth) != healthIntervals || metrics.CheckRate != "98.9%" {
		t.Fatalf("incorrect 24-hour coverage: %d intervals, %s", len(metrics.CheckHealth), metrics.CheckRate)
	}
	first, gap, last := metrics.CheckHealth[0], metrics.CheckHealth[1], metrics.CheckHealth[healthIntervals-1]
	if first.State != "error" || gap.State != "" || !strings.Contains(gap.Label, "No checks recorded") ||
		last.State != "success" || !strings.Contains(last.Label, "90 successful") {
		t.Fatalf("wrong interval summaries: %+v, %+v, %+v", first, gap, last)
	}
}
