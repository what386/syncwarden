package webui

import (
	"net/url"
	"testing"
	"time"

	"syncwarden/internal/services"
	"syncwarden/internal/storage"
	"syncwarden/internal/syncing"
)

func TestHistoryCombinesHealthAndKeepsPerformanceSeparate(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	cfg := storage.Config{Endpoints: []storage.Endpoint{
		{Name: "Cloud", Account: storage.Account{Server: "https://cloud.example.test"}},
		{Name: "Local", Account: storage.Account{Server: "https://local.example.test"}},
	}}
	roles := syncing.EndpointRoles(cfg)
	checks := []services.RevisionCheck{
		{Finished: now.Add(-time.Minute), Samples: []services.RevisionSample{{Role: roles[0], Millis: 800, OK: true}}},
		{Finished: now.Add(-time.Hour), Samples: []services.RevisionSample{{Role: roles[0], Millis: 500, OK: true, Recovered: true}}},
		{Finished: now.Add(-2 * time.Hour), Samples: []services.RevisionSample{{Role: roles[0], Millis: 2000}}},
		{Finished: now.Add(-25 * time.Hour), Samples: []services.RevisionSample{{Role: roles[0], Millis: 3000, OK: true}}},
	}
	ops := []historyOperation{
		operationFromRun(services.RunSummary{Kind: "Manual sync", Status: "success", Finished: now, Duration: 8, Items: 3}),
		operationFromRun(services.RunSummary{Kind: "Automatic sync", Status: "success", Finished: now.Add(-time.Minute), Duration: 10, Conflicts: 1}),
		operationFromRun(services.RunSummary{Kind: "Manual backup", Status: "error", Finished: now.Add(-time.Minute), Duration: 20}),
	}
	for _, check := range checks {
		ops = append(ops, operationFromCheck(check, endpointNames(cfg)))
	}
	m := buildHistoryMetrics(cfg, now, ops, checks)
	if m.Health != (healthCounts{Successful: 2, Partial: 2, Failed: 1}) || m.Rate != "40.0%" {
		t.Fatalf("unexpected combined health: %+v (%s)", m.Health, m.Rate)
	}
	last := m.Intervals[m.LatestInterval()]
	if last.State() != "Warning" || last.Syncs != 2 || last.Checks != 1 || m.Intervals[44].State() != "Failed" ||
		m.Intervals[0].State() != "No data" {
		t.Fatal("intervals should combine syncs and checks and preserve the most severe result")
	}
	if m.Duration.Latest != "8.0 s" || m.Duration.Mean != "9.0 s" || m.Duration.Peak != "10.0 s" ||
		len(m.Duration.Points) != 2 || m.Items != 3 {
		t.Fatalf("expected performance metrics to include only full syncs: %+v", m.Duration)
	}
	if !m.HasLatency || m.Latency[0].Latest != "800 ms" || len(m.Latency[0].Points) != 2 || len(m.Latency[1].Points) != 0 {
		t.Fatalf("expected latency to include only successful revision requests: %+v", m.Latency)
	}
	filter := readOperationFilters(url.Values{"type": {"Sync"}, "trigger": {"Automatic"}, "status": {"Partial"}})
	if !filter.match(ops[1]) || filter.match(ops[0]) || filter.match(ops[4]) {
		t.Fatal("operation filters should apply type, trigger, and status together")
	}
}
