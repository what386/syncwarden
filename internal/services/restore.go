package services

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"time"

	"syncwarden/internal/backup"
	"syncwarden/internal/storage"
	"syncwarden/internal/syncing"
)

type RestoreDestination struct {
	Role, Name string
}

type RestoreOptions struct {
	Created            time.Time
	SourceRole         string
	Destinations       []RestoreDestination
	PasswordConfigured bool
	Busy               bool
}

type restoreApproval struct {
	token, archive, destination, stamp string
	expires                            time.Time
}

var ErrRestoreApproval = errors.New("Preview the restore again before confirming it.")

func (s *Service) recoveryPassword(cfg storage.Config) string {
	if cfg.Backup.Password != "" {
		return cfg.Backup.Password
	}
	password, _ := storage.RecoveryPassword(s.file)
	return password
}

func (s *Service) RestoreOptions(name string) (RestoreOptions, error) {
	state := s.Snapshot()
	if state.Config.Backup.Directory == "" {
		return RestoreOptions{}, os.ErrNotExist
	}
	record, ok := backup.FindArchive(state.Config.Backup.Directory, name)
	if !ok {
		return RestoreOptions{}, os.ErrNotExist
	}
	options := RestoreOptions{
		Created: record.Created, SourceRole: record.Role,
		PasswordConfigured: s.recoveryPassword(state.Config) != "", Busy: state.Active != "",
	}
	for i, role := range syncing.EndpointRoles(state.Config) {
		options.Destinations = append(options.Destinations, RestoreDestination{Role: role, Name: state.Config.Endpoints[i].Name})
	}
	return options, nil
}

func (s *Service) PreviewRestore(ctx context.Context, name, destination string) (syncing.RestorePreview, string, error) {
	s.mu.Lock()
	if err := s.operationReady(); err != nil {
		s.mu.Unlock()
		return syncing.RestorePreview{}, "", err
	}
	cfg := s.cfg
	cfg.Backup.Password = s.recoveryPassword(cfg)
	if cfg.Backup.Password == "" {
		s.mu.Unlock()
		return syncing.RestorePreview{}, "", ErrBackupPasswordUnavailable
	}
	s.restore = nil
	s.begin("Restore preview")
	s.workers.Add(1)
	s.mu.Unlock()
	defer s.workers.Done()
	defer func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.active = ""
		close(s.idle)
	}()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(s.ctx, cancel)
	defer stop()
	f, _, err := openBackupArchive(cfg.Backup.Directory, name)
	if err != nil {
		return syncing.RestorePreview{}, "", err
	}
	preview, _, err := syncing.NewSynchronizer(cfg, s.log).RestoreArchive(ctx, f, destination, "")
	if err != nil {
		return syncing.RestorePreview{}, "", errors.New(redact(cfg, err.Error()))
	}
	if preview.Items == 0 {
		return preview, "", nil
	}
	approval := restoreApproval{rand.Text(), name, destination, preview.Stamp, time.Now().Add(10 * time.Minute)}
	s.mu.Lock()
	s.restore = &approval
	s.mu.Unlock()
	return preview, approval.token, nil
}

func (s *Service) Restore(name, destination, token string) (syncing.Report, error) {
	s.mu.Lock()
	if err := s.operationReady(); err != nil {
		s.mu.Unlock()
		return syncing.Report{}, err
	}
	approval := s.restore
	if approval == nil || approval.token != token || approval.archive != name ||
		approval.destination != destination || !time.Now().Before(approval.expires) {
		s.mu.Unlock()
		return syncing.Report{}, ErrRestoreApproval
	}
	s.restore = nil
	cfg := s.cfg
	cfg.Backup.Password = s.recoveryPassword(cfg)
	if cfg.Backup.Password == "" {
		s.mu.Unlock()
		return syncing.Report{}, ErrBackupPasswordUnavailable
	}
	f, _, err := openBackupArchive(cfg.Backup.Directory, name)
	if err != nil {
		s.mu.Unlock()
		return syncing.Report{}, err
	}
	s.begin("Restore")
	s.runError = ""
	s.workers.Add(1)
	s.mu.Unlock()
	defer s.workers.Done()

	_, report, err := syncing.NewSynchronizer(cfg, s.log).RestoreArchive(context.Background(), f, destination, approval.stamp)
	s.finish(cfg, "Restore", report, nil, err)
	if err != nil {
		return report, errors.New(redact(cfg, err.Error()))
	}
	return report, nil
}
