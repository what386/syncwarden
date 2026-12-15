package services

import (
	"errors"
	"os"
	"time"

	"syncwarden/internal/backup"
	"syncwarden/internal/storage"
	"syncwarden/internal/syncing"
)

type BackupInventory struct {
	Latest       backup.SnapshotSet
	Due          bool
	Next         time.Time
	Archives     []backup.Record
	ArchiveError bool
	LatestSizes  map[string]int64
}

// ReadBackups describes backup files and scheduling for a configuration snapshot.
func ReadBackups(cfg storage.Config, now time.Time, includeFormer bool) BackupInventory {
	var inventory BackupInventory
	if cfg.Backup.Directory == "" {
		return inventory
	}
	roles := syncing.EndpointRoles(cfg)
	identity := syncing.Identity(cfg)
	inventory.Latest = backup.Available(cfg.Backup.Directory, cfg.Sync.BackupMetadataDir(), identity, roles...)
	inventory.LatestSizes = make(map[string]int64, len(inventory.Latest.Archives))
	for role, path := range inventory.Latest.Paths(cfg.Backup.Directory) {
		if info, err := os.Stat(path); err == nil {
			inventory.LatestSizes[role] = info.Size()
		}
	}
	inventory.Due = backup.Due(cfg.Backup.Directory, cfg.Sync.BackupMetadataDir(), identity, cfg.Backup, now, roles...)
	if cfg.Sync.Automatic && cfg.Backup.Enabled() && !inventory.Due {
		inventory.Next = backup.NextPeriod(now, cfg.Backup.Cadence())
	}
	if includeFormer {
		roles = nil
	}
	archives, err := backup.Archives(cfg.Backup.Directory, roles...)
	inventory.Archives, inventory.ArchiveError = archives, err != nil
	return inventory
}

func (s *Service) OpenBackup(name string) (*os.File, time.Time, error) {
	cfg := s.Snapshot().Config
	return openBackupArchive(cfg.Backup.Directory, name)
}

func (s *Service) OpenLatestBackup(role string) (*os.File, time.Time, error) {
	cfg := s.Snapshot().Config
	if !cfg.Backup.Enabled() {
		return nil, time.Time{}, os.ErrNotExist
	}
	set, ok := backup.Latest(cfg.Backup.Directory, cfg.Sync.BackupMetadataDir(), syncing.Identity(cfg), syncing.EndpointRoles(cfg)...)
	if !ok {
		return nil, time.Time{}, os.ErrNotExist
	}
	file, _, err := openBackupArchive(cfg.Backup.Directory, set.Archives[role])
	return file, set.Created, err
}

func openBackupArchive(directory, name string) (*os.File, time.Time, error) {
	if directory == "" {
		return nil, time.Time{}, os.ErrNotExist
	}
	archive, ok := backup.FindArchive(directory, name)
	if !ok {
		return nil, time.Time{}, os.ErrNotExist
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer root.Close()
	file, err := root.Open(name)
	if err != nil {
		return nil, time.Time{}, err
	}
	if info, err := file.Stat(); err != nil || !info.Mode().IsRegular() {
		file.Close()
		return nil, time.Time{}, os.ErrNotExist
	}
	return file, archive.Created, nil
}

var ErrBackupPasswordUnavailable = errors.New("Configure the archive's encryption password in Settings to restore it.")
