package services

import (
	"context"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"syncwarden/internal/syncing"
)

func TestServicePersistsOperationHistory(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "settings.json")
	data := `{
		"endpoints":[
			{"server":"https://one.example.test","client_id":"one","client_secret":"secret-one","password":"pass-one"},
			{"server":"https://two.example.test","client_id":"two","client_secret":"secret-two","password":"pass-two"}
		],
		"sync":{"state_dir":"./state","automatic":false},
		"backup":{"retention_daily":0,"retention_weekly":0,"retention_monthly":0}
	}`
	if err := os.WriteFile(file, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	logger := log.New(io.Discard, "", 0)
	s := New(context.Background(), file, logger)
	cfg := s.Snapshot().Config
	if !s.Snapshot().Configured {
		t.Fatalf("settings did not load: %s", s.Snapshot().ConfigError)
	}
	now := time.Now().UTC()
	roles := syncing.EndpointRoles(cfg)
	s.lastChecked = now
	s.begin("Manual sync")
	s.recordSyncProgress(syncing.SyncProgress{Stage: "create_items", ChangesApplied: 1})
	if state := s.Snapshot(); !state.Syncing || state.SyncProgress.ChangesApplied != 1 {
		t.Fatalf("unexpected active operation: %+v", state)
	}
	s.finish(cfg, "Manual sync", syncing.Report{Status: "success", Finished: now, AddedItems: 2,
		EndpointResults: []syncing.EndpointResult{{Role: roles[0], Items: 2}, {Role: roles[1]}}}, nil, nil)
	s.begin("Scheduled backup")
	s.finish(cfg, "Scheduled backup", syncing.Report{Status: "success", Finished: now.Add(time.Minute), BackupCreated: true}, nil, nil)
	s.begin("Automatic sync")
	s.finish(cfg, "Automatic sync", syncing.Report{Status: "error", Stage: "create_items", Finished: now.Add(2 * time.Minute)}, nil,
		errors.New("could not copy private item name"))

	reopened := New(context.Background(), file, logger).Snapshot()
	if len(reopened.Runs) != 3 || reopened.Runs[0].Stage != "create_items" || reopened.Runs[2].Items != 2 ||
		!reopened.LastSync.Equal(now) || !reopened.LastTransfer.Equal(now) || !reopened.LastChecked.IsZero() {
		t.Fatalf("unexpected restored state: %+v", reopened)
	}
	saved, err := os.ReadFile(historyPath(cfg.Sync.MetadataDir()))
	if err != nil || strings.Contains(string(saved), "private item name") {
		t.Fatalf("operation history should omit raw error details: %v", err)
	}
}
