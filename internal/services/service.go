// Package services coordinates application operations for the user interfaces.
package services

import (
	"context"
	"errors"
	"log"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"syncwarden/internal/backup"
	"syncwarden/internal/storage"
	"syncwarden/internal/syncing"
)

var errBusy = errors.New("An operation is in progress. Try again when it finishes.")

type Service struct {
	ctx  context.Context
	file string
	log  *log.Logger

	mu                   sync.Mutex
	workers              sync.WaitGroup
	cfg                  storage.Config
	configErr            string
	cancelWatch          context.CancelFunc
	active               string
	syncProgress         syncing.SyncProgress
	idle                 chan struct{}
	lastChecked          time.Time
	nextCheck            time.Time
	watchError, runError string
	history              runHistory
	diagnostics          *DoctorReport
	restore              *restoreApproval
}

func New(ctx context.Context, file string, logger *log.Logger) *Service {
	s := &Service{ctx: ctx, file: file, log: logger}
	data, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return s
	}
	if err != nil {
		s.configErr = "Could not read the configuration file."
		return s
	}
	cfg, err := storage.LoadBytes(file, data)
	if err != nil {
		s.configErr = err.Error()
		return s
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.apply(cfg)
	return s
}

func (s *Service) configured() bool { return len(s.cfg.Endpoints) >= 2 }

// apply is called under mu, with no active operation.
func (s *Service) apply(cfg storage.Config) {
	if s.cancelWatch != nil {
		s.cancelWatch()
		s.cancelWatch = nil
	}
	stateDirChanged := s.cfg.Sync.StateDir != cfg.Sync.StateDir
	if s.cfg.Sync.StateDir != "" && stateDirChanged {
		previous := s.cfg.Sync.BackupMetadataDir()
		if err := backup.RecordSchedule(previous, "", nil, time.Now()); err != nil {
			s.log.Printf("Could not record paused backup schedule: %v", err)
		}
	}
	s.cfg = cfg
	s.restore = nil
	s.configErr = ""
	s.lastChecked = time.Time{}
	s.nextCheck = time.Time{}
	s.watchError, s.runError = "", ""
	s.diagnostics = nil
	identity := syncing.Identity(cfg)
	cadence := ""
	if cfg.Sync.Automatic {
		cadence = cfg.Backup.Cadence()
	}
	if err := backup.RecordSchedule(cfg.Sync.BackupMetadataDir(), cadence, syncing.EndpointRoles(cfg), time.Now()); err != nil {
		s.log.Printf("Could not record backup schedule: %v", err)
	}
	if stateDirChanged || s.history.Identity != identity {
		s.history = loadHistory(cfg.Sync.MetadataDir(), identity)
	}
	if !cfg.Sync.Automatic {
		return
	}

	syncer := syncing.NewSynchronizer(cfg, s.log)
	syncer.OnProgress = s.recordSyncProgress
	watch, err := syncing.NewWatcher(syncer, nil)
	if err != nil {
		s.watchError = redact(cfg, err.Error())
		return
	}
	ctx, cancel := context.WithCancel(s.ctx)
	s.cancelWatch = cancel
	roles := syncing.EndpointRoles(cfg)
	watch.Probed = func(results []syncing.ProbeResult, finished time.Time) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if ctx.Err() != nil {
			return
		}
		check := RevisionCheck{Finished: finished}
		for _, result := range results {
			check.Samples = append(check.Samples, RevisionSample{
				Role: roles[result.Index], Millis: result.Elapsed.Milliseconds(), OK: result.OK, Recovered: result.Recovered,
			})
		}
		s.history.Checks = append([]RevisionCheck{check}, s.history.Checks...)
		s.history.Checks = s.history.Checks[:min(len(s.history.Checks), revisionHistoryLimit)]
		s.saveHistory()
	}
	watch.Waiting = func(next time.Time) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if ctx.Err() == nil {
			s.nextCheck = next
		}
	}
	watch.Checked = func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if ctx.Err() == nil {
			s.lastChecked = time.Now().UTC()
		}
	}
	watch.CycleDone = func(err error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if ctx.Err() != nil {
			return
		}
		s.watchError = ""
		if err != nil {
			s.watchError = redact(cfg, err.Error())
		}
	}
	watch.Run = func(_ context.Context, dry, backupOnly bool) (syncing.Report, error) {
		kind := "Automatic sync"
		if backupOnly {
			kind = "Scheduled backup"
		}
		if err := s.beginScheduled(ctx, kind); err != nil {
			return syncing.Report{}, err
		}
		report, err := syncer.Do(context.Background(), dry, backupOnly)
		s.finish(cfg, kind, report, nil, err)
		return report, err
	}
	s.workers.Go(func() {
		if err := watch.Watch(ctx, false); err != nil {
			watch.CycleDone(err)
		}
	})
}

func (s *Service) begin(kind string) {
	s.active = kind
	s.idle = make(chan struct{})
}

func (s *Service) recordSyncProgress(progress syncing.SyncProgress) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if isSyncOperation(s.active) {
		s.syncProgress = progress
	}
}

func (s *Service) beginScheduled(ctx context.Context, kind string) error {
	for {
		s.mu.Lock()
		if err := ctx.Err(); err != nil {
			s.mu.Unlock()
			return err
		}
		if s.active == "" {
			s.begin(kind)
			s.mu.Unlock()
			return nil
		}
		idle := s.idle
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-idle:
		}
	}
}

func (s *Service) Start(action string) error {
	kind, ok := map[string]string{"sync": "Manual sync", "doctor": "Diagnostics", "backup": "Manual backup"}[action]
	if !ok {
		return errors.New("Unknown operation.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.operationReady(); err != nil {
		return err
	}
	cfg := s.cfg
	if action == "backup" && !cfg.Backup.Enabled() {
		return errors.New("Backups are disabled.")
	}
	s.begin(kind)
	s.runError = ""
	s.workers.Go(func() {
		if action == "doctor" {
			report := NewDiagnoser(cfg).Check(s.ctx)
			s.finish(cfg, kind, syncing.Report{}, &report, nil)
			return
		}
		syncer := syncing.NewSynchronizer(cfg, s.log)
		var report syncing.Report
		var err error
		if action == "backup" {
			report, err = syncer.Capture(context.Background())
		} else {
			syncer.OnProgress = s.recordSyncProgress
			report, err = syncer.Do(context.Background(), false, false)
		}
		s.finish(cfg, kind, report, nil, err)
	})
	return nil
}

// operationReady is called with the service mutex held.
func (s *Service) operationReady() error {
	if s.ctx.Err() != nil {
		return errors.New("Syncwarden is shutting down.")
	}
	if !s.configured() {
		return errors.New("Save your vault settings first.")
	}
	if s.active != "" {
		return errBusy
	}
	return nil
}

func (s *Service) Preview(ctx context.Context) (syncing.Report, error) {
	return s.runInteractive(ctx, "Preview", false, nil)
}

func (s *Service) InspectConflicts(ctx context.Context) (syncing.Report, error) {
	return s.runInteractive(ctx, "Inspect conflicts", true, nil)
}

func (s *Service) ResolveConflict(ctx context.Context, choice syncing.ConflictChoice) (syncing.Report, error) {
	return s.runInteractive(ctx, "Conflict resolution", false, &choice)
}

func (s *Service) runInteractive(ctx context.Context, kind string, conflicts bool, choice *syncing.ConflictChoice) (syncing.Report, error) {
	s.mu.Lock()
	if err := s.operationReady(); err != nil {
		s.mu.Unlock()
		return syncing.Report{}, err
	}
	cfg := s.cfg
	s.begin(kind)
	s.workers.Add(1)
	s.mu.Unlock()
	defer s.workers.Done()
	if choice == nil {
		defer func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.active = ""
			close(s.idle)
		}()
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(s.ctx, cancel)
	defer stop()
	syncer := syncing.NewSynchronizer(cfg, s.log)
	var report syncing.Report
	var err error
	switch {
	case choice != nil:
		report, err = syncer.ResolveConflict(ctx, *choice)
	case conflicts:
		report, err = syncer.InspectConflicts(ctx)
	default:
		report, err = syncer.Preview(ctx)
	}
	if err != nil {
		report.Status = "error"
		report.Error = redact(cfg, err.Error())
	}
	if report.Finished.IsZero() {
		report.Finished = time.Now().UTC()
	}
	if choice != nil {
		s.finish(cfg, kind, report, nil, err)
	}
	return report, nil
}

func (s *Service) finish(cfg storage.Config, kind string, report syncing.Report, doctor *DoctorReport, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer close(s.idle)
	s.active = ""
	s.syncProgress = syncing.SyncProgress{}
	if err != nil && kind != "Automatic sync" && kind != "Scheduled backup" {
		s.runError = kind + " failed. " + redact(cfg, err.Error())
		s.log.Print(s.runError)
	}
	if doctor != nil {
		for i := range doctor.Checks {
			doctor.Checks[i].Detail = redact(cfg, doctor.Checks[i].Detail)
		}
		s.diagnostics = doctor
		return
	}
	if report.Finished.IsZero() {
		report.Finished = time.Now().UTC()
	}
	summary := RunSummary{
		Kind: kind, Status: report.Status, Stage: report.Stage, Finished: report.Finished,
		RestoreTarget: report.RestoreTarget,
		Items:         report.AddedItems, Folders: report.AddedFolders, Attachments: report.AddedAttachments,
		Passkeys: report.AddedPasskeys, BackupCreated: report.BackupCreated,
		Updates: report.UpdatedItems, Trashed: report.TrashedItems, Conflicts: len(report.Conflicts), LinksChecked: report.LinksChecked,
		Deferred: report.Limited, RecoveredErrors: report.RecoveredErrors,
		EndpointResults: report.EndpointResults,
		Inventories:     report.Inventories, Directions: report.Directions, Duration: report.Duration,
	}
	if report.BackupCreated {
		summary.Archives = len(report.BackupPaths)
	}
	if summary.IsFullSync() && summary.Status == "success" {
		s.history.LastSync = summary.Finished
	}
	if summary.IsSync() && summary.HasTransfers() {
		s.history.LastTransfer = summary.Finished
	}
	s.history.Runs = append([]RunSummary{summary}, s.history.Runs...)
	s.history.Runs = s.history.Runs[:min(len(s.history.Runs), historyLimit)]
	s.saveHistory()
}

func redact(cfg storage.Config, detail string) string {
	replacements := []string{cfg.Backup.Password}
	for _, endpoint := range cfg.Endpoints {
		replacements = append(replacements, endpoint.ClientID, endpoint.ClientSecret, endpoint.Password)
	}
	slices.SortFunc(replacements, func(a, b string) int { return len(b) - len(a) })
	for _, secret := range replacements {
		if secret != "" {
			detail = strings.ReplaceAll(detail, secret, "[redacted]")
		}
	}
	return detail
}
