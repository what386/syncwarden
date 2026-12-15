package services

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"time"

	"syncwarden/internal/storage"
	"syncwarden/internal/syncing"
)

const historyLimit = 200
const revisionHistoryLimit = 4096

type RunSummary struct {
	Kind, Status, Stage                   string
	RestoreTarget                         string `json:",omitempty"`
	Finished                              time.Time
	Items, Folders, Attachments, Passkeys int
	Updates, Conflicts                    int
	Trashed                               int `json:",omitempty"`
	Deferred                              int `json:",omitempty"`
	RecoveredErrors                       int `json:",omitempty"`
	LinksChecked                          bool
	BackupCreated                         bool
	EndpointResults                       []syncing.EndpointResult    `json:",omitempty"`
	Inventories                           []syncing.Inventory         `json:",omitempty"`
	Directions                            []syncing.TransferDirection `json:",omitempty"`
	Duration                              float64                     `json:",omitempty"`
	Archives                              int                         `json:",omitempty"`
}

func (r RunSummary) HasChanges() bool {
	return r.HasTransfers() || r.Trashed > 0
}

func (r RunSummary) HasTransfers() bool {
	return r.Items+r.Folders+r.Attachments+r.Passkeys+r.Updates > 0
}

func (r RunSummary) IdleCheck() bool {
	return (r.Kind == "Revision check" || r.Kind == "Automatic sync") && r.Status == "success" &&
		!r.HasChanges() && !r.BackupCreated && r.Conflicts == 0
}

func (r RunSummary) IsBackup() bool {
	return r.BackupCreated || r.Kind == "Manual backup" || r.Kind == "Scheduled backup" ||
		r.Stage == "backup" || r.Stage == "retention"
}

func (r RunSummary) EndpointResult(role string) *syncing.EndpointResult {
	for _, result := range r.EndpointResults {
		if result.Role == role {
			return &result
		}
	}
	return nil
}

func (r RunSummary) IsFullSync() bool {
	return isSyncOperation(r.Kind)
}

func (r RunSummary) IsSync() bool {
	return r.IsFullSync() || r.Kind == "Revision check" || r.Kind == "Conflict resolution"
}

func isSyncOperation(kind string) bool {
	return kind == "Automatic sync" || kind == "Manual sync"
}

type runHistory struct {
	Identity     string
	Runs         []RunSummary
	LastSync     time.Time
	LastTransfer time.Time
	Checks       []RevisionCheck
}

type RevisionSample struct {
	Role      string
	Millis    int64
	OK        bool
	Recovered bool `json:",omitempty"`
}

type RevisionCheck struct {
	Finished time.Time
	Samples  []RevisionSample
}

func (c RevisionCheck) OK() bool {
	return len(c.Samples) > 0 && c.Samples[len(c.Samples)-1].OK
}

func historyPath(metadataDir string) string { return filepath.Join(metadataDir, "web-history.json") }

func loadHistory(metadataDir, identity string) runHistory {
	var history runHistory
	data, err := os.ReadFile(historyPath(metadataDir))
	if err != nil || json.Unmarshal(data, &history) != nil || history.Identity != identity {
		return runHistory{Identity: identity}
	}
	history.Runs = slices.DeleteFunc(history.Runs, func(run RunSummary) bool { return run.Kind == "Preview" })
	history.Runs = history.Runs[:min(len(history.Runs), historyLimit)]
	history.Checks = history.Checks[:min(len(history.Checks), revisionHistoryLimit)]
	if history.LastTransfer.IsZero() {
		for _, run := range history.Runs {
			if run.IsSync() && run.HasTransfers() {
				history.LastTransfer = run.Finished
				break
			}
		}
	}
	return history
}

// saveHistory is called with the service mutex held.
func (s *Service) saveHistory() {
	data, marshalErr := json.Marshal(s.history)
	if marshalErr != nil || storage.AtomicWrite(historyPath(s.cfg.Sync.MetadataDir()), data) != nil {
		s.log.Print("Could not SaveSettings web activity history")
	}
}
