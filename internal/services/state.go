package services

import (
	"time"

	"syncwarden/internal/storage"
	"syncwarden/internal/syncing"
)

// State is a read-only snapshot of configuration and operational state.
type State struct {
	Config                                         storage.Config
	Configured                                     bool
	ConfigError, Active, WatchError, RunError      string
	Syncing                                        bool
	SyncProgress                                   syncing.SyncProgress
	LastChecked, NextCheck, LastSync, LastTransfer time.Time
	Runs                                           []RunSummary
	Checks                                         []RevisionCheck
	Diagnostics                                    *DoctorReport
}

func (s *Service) Snapshot() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	return State{
		Config: s.cfg, Configured: s.configured(), ConfigError: s.configErr,
		Active: s.active, WatchError: s.watchError, RunError: s.runError,
		Syncing: isSyncOperation(s.active), SyncProgress: s.syncProgress,
		LastChecked: s.lastChecked, NextCheck: s.nextCheck,
		LastSync: s.history.LastSync, LastTransfer: s.history.LastTransfer,
		Runs: s.history.Runs, Checks: s.history.Checks, Diagnostics: s.diagnostics,
	}
}

// Wait waits for operations to finish after the service context has been cancelled.
func (s *Service) Wait() {
	s.mu.Lock()
	s.mu.Unlock()
	s.workers.Wait()
}
