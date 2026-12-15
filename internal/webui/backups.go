package webui

import (
	"cmp"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"syncwarden/internal/backup"
	"syncwarden/internal/services"
	"syncwarden/internal/storage"
	"syncwarden/internal/syncing"
)

const backupsPerPage = 20

type backupArchive struct {
	Name, Vault, Size string
	Created           time.Time
	Retention         []string
	Verification      *backup.Verification
	Changed           bool
	bytes             int64
}

type backupVault struct {
	Role, Name string
	Configured bool
	Bytes      int64
	Count      int
}

type backupFilters struct {
	Vault, Retention, Sort, From, To string
	Days                             int
	page                             int
	from, until                      time.Time
}

type backupsPage struct {
	Status, Storage                                                 string
	CanBackUp, Busy, ArchiveError, HistoryError, SchedulePaused     bool
	Count, Protected, Configured, Matches, First, Last, Page, Pages int
	Next, LatestSet, Oldest                                         time.Time
	HealthStart, HealthMiddle, HealthEnd                            string
	Vaults                                                          []backupVault
	Entries                                                         []backupArchive
	Health                                                          []backupHealthRow
	Trend                                                           backupStorage
	StorageShares                                                   []storageShare
	Filters                                                         backupFilters
	Previous, NextPage                                              string
	TotalBytes                                                      int64
}

func (p backupsPage) StorageMidpoint() string { return archiveSize(p.TotalBytes / 2) }

func (u *ui) showBackups(w http.ResponseWriter, r *http.Request) {
	u.renderBackups(w, r, http.StatusOK, "")
}

func (u *ui) startBackup(w http.ResponseWriter, r *http.Request) {
	if !parseForm(w, r, u.session(r).CSRF) {
		return
	}
	if err := u.service.Start("backup"); err != nil {
		u.renderBackups(w, r, http.StatusConflict, err.Error())
		return
	}
	http.Redirect(w, r, "/backups", http.StatusSeeOther)
}

func (u *ui) renderBackups(w http.ResponseWriter, r *http.Request, status int, message string) {
	state := u.service.Snapshot()
	now := time.Now()
	inventory := services.ReadBackups(state.Config, now, true)
	history, historyErr := backup.ReadHistory(state.Config.Sync.BackupMetadataDir())
	var points []backup.RecoveryPoint
	var pointsErr error
	if state.Config.Backup.Directory != "" {
		points, pointsErr = backup.RecoveryPoints(state.Config.Sync.BackupMetadataDir(), inventory.Archives)
	}
	view := buildBackupsPage(state, inventory, history, points, now, r.URL.Query())
	view.HistoryError = historyErr != nil || pointsErr != nil
	u.render(w, r, status, "backups", pageData{Backups: view, Error: message})
}

func buildBackupsPage(state services.State, inventory services.BackupInventory, history backup.History, points []backup.RecoveryPoint, now time.Time, query url.Values) backupsPage {
	cfg := state.Config
	view := backupsPage{
		CanBackUp: state.Configured && cfg.Backup.Enabled(), Busy: state.Active != "",
		ArchiveError: inventory.ArchiveError, Next: inventory.Next, Count: len(inventory.Archives),
		Filters:        readBackupFilters(query),
		SchedulePaused: cfg.Backup.Enabled() && !cfg.Sync.Automatic,
	}
	running := state.Active == "Manual backup" || state.Active == "Scheduled backup"
	switch {
	case !state.Configured:
		view.Status = "Connect your vaults to create backups."
	case !cfg.Backup.Enabled():
		view.Status = "Backups are disabled"
	case running:
		view.Status = "Creating encrypted backups…"
	case inventory.ArchiveError:
		view.Status = "Could not read the backup directory"
	case inventory.Due:
		view.Status = "Backup due"
		if cfg.Sync.Automatic {
			view.Next = state.NextCheck
		}
	default:
		view.Status = "Up to date"
	}
	if view.CanBackUp && !running && !view.ArchiveError {
		for _, run := range state.Runs {
			if run.IsBackup() {
				if run.Status == "error" && (run.Stage == "backup" || run.Stage == "retention" || !run.BackupCreated) {
					view.Status = "Last backup operation failed"
				}
				break
			}
		}
		if view.Status == "Up to date" {
			for _, archive := range inventory.Archives {
				if inventory.Latest.Archives[archive.Role] == filepath.Base(archive.Path) {
					if result, ok := history.ArchiveVerification(archive); ok && !result.OK {
						view.Status = "Latest set failed verification"
						break
					}
				}
			}
		}
	}
	view.loadArchives(cfg, inventory.Archives, points, history, now, query)
	view.Health = backupHealth(view.Vaults, history, now)
	view.HealthEnd = now.UTC().Format("Jan 2")
	view.HealthMiddle = now.UTC().AddDate(0, 0, -6).Format("Jan 2")
	view.HealthStart = now.UTC().AddDate(0, 0, -13).Format("Jan 2")
	current := backup.StorageSample{At: now, Bytes: view.TotalBytes, Archives: view.Count}
	if !view.ArchiveError {
		view.Trend = storageTrend(history.Storage, current, view.Filters.Days)
		view.StorageShares = storageShares(view.Vaults, view.TotalBytes)
	}
	return view
}

func readBackupFilters(q url.Values) backupFilters {
	f := backupFilters{Sort: "newest", Days: 30, Vault: q.Get("vault")}
	switch q.Get("retention") {
	case "daily", "weekly", "monthly", "unclassified":
		f.Retention = q.Get("retention")
	}
	switch q.Get("sort") {
	case "oldest", "largest", "smallest":
		f.Sort = q.Get("sort")
	}
	switch q.Get("days") {
	case "7":
		f.Days = 7
	case "90":
		f.Days = 90
	}
	if date, err := time.Parse(time.DateOnly, q.Get("from")); err == nil {
		f.from, f.From = date, q.Get("from")
	}
	if date, err := time.Parse(time.DateOnly, q.Get("to")); err == nil {
		f.until, f.To = date.AddDate(0, 0, 1), q.Get("to")
	}
	f.page, _ = strconv.Atoi(q.Get("page"))
	return f
}

func (p *backupsPage) loadArchives(cfg storage.Config, records []backup.Record, points []backup.RecoveryPoint, history backup.History, now time.Time, query url.Values) {
	indices := make(map[string]int)
	for i, role := range syncing.EndpointRoles(cfg) {
		indices[role] = len(p.Vaults)
		p.Vaults = append(p.Vaults, backupVault{Role: role, Name: cfg.Endpoints[i].Name, Configured: true})
	}
	p.Configured = len(p.Vaults)
	var configuredRecords []backup.Record
	for _, archive := range records {
		index, known := indices[archive.Role]
		if !known {
			id := strings.TrimPrefix(archive.Role, "endpoint-")
			index = len(p.Vaults)
			indices[archive.Role] = index
			p.Vaults = append(p.Vaults, backupVault{Role: archive.Role, Name: "Unconfigured vault · " + id[:min(8, len(id))]})
		}
		vault := &p.Vaults[index]
		vault.Bytes += archive.Size
		vault.Count++
		p.TotalBytes += archive.Size
		if p.Oldest.IsZero() || archive.Created.Before(p.Oldest) {
			p.Oldest = archive.Created
		}
		if vault.Configured {
			configuredRecords = append(configuredRecords, archive)
		}
	}
	for i := range p.Vaults {
		if p.Vaults[i].Configured && p.Vaults[i].Count > 0 {
			p.Protected++
		}
	}
	p.Storage = archiveSize(p.TotalBytes)
	if _, known := indices[p.Filters.Vault]; !known {
		p.Filters.Vault = ""
	}
	categories := backup.RetentionCategories(configuredRecords, cfg.Backup, now)
	for _, point := range points {
		if p.LatestSet.IsZero() && p.Configured > 0 && point.Expected == p.Configured && len(point.Archives) == point.Expected {
			complete := true
			for _, archive := range point.Archives {
				complete = complete && p.Vaults[indices[archive.Role]].Configured
			}
			if complete {
				p.LatestSet = point.Created
			}
		}
	}
	for _, record := range records {
		retention := categories[record.Path]
		if len(retention) == 0 {
			retention = []string{"unclassified"}
		}
		if p.Filters.Vault != "" && record.Role != p.Filters.Vault ||
			p.Filters.Retention != "" && !slices.Contains(retention, p.Filters.Retention) ||
			!p.Filters.from.IsZero() && record.Created.Before(p.Filters.from) ||
			!p.Filters.until.IsZero() && !record.Created.Before(p.Filters.until) {
			continue
		}
		archive := backupArchive{
			Name: filepath.Base(record.Path), Vault: p.Vaults[indices[record.Role]].Name,
			Size: archiveSize(record.Size), Created: record.Created, Retention: retention, bytes: record.Size,
		}
		if result, ok := history.ArchiveVerification(record); ok {
			archive.Verification = &result
		} else {
			_, archive.Changed = history.Verifications[archive.Name]
		}
		p.Entries = append(p.Entries, archive)
	}
	p.pageEntries(query)
}

func (p *backupsPage) pageEntries(query url.Values) {
	slices.SortStableFunc(p.Entries, func(a, b backupArchive) int {
		switch p.Filters.Sort {
		case "oldest":
			return a.Created.Compare(b.Created)
		case "largest":
			if order := cmp.Compare(b.bytes, a.bytes); order != 0 {
				return order
			}
		case "smallest":
			if order := cmp.Compare(a.bytes, b.bytes); order != 0 {
				return order
			}
		}
		return b.Created.Compare(a.Created)
	})
	p.Matches = len(p.Entries)
	p.Pages = max(1, (p.Matches+backupsPerPage-1)/backupsPerPage)
	p.Page = min(max(1, p.Filters.page), p.Pages)
	start := (p.Page - 1) * backupsPerPage
	p.Last = min(p.Matches, start+backupsPerPage)
	if p.Matches > 0 {
		p.First = start + 1
	}
	p.Entries = p.Entries[start:p.Last]
	if p.Page > 1 {
		query.Set("page", strconv.Itoa(p.Page-1))
		p.Previous = "/backups?" + query.Encode() + "#archives"
	}
	if p.Page < p.Pages {
		query.Set("page", strconv.Itoa(p.Page+1))
		p.NextPage = "/backups?" + query.Encode() + "#archives"
	}
}

func (u *ui) downloadArchive(w http.ResponseWriter, r *http.Request) {
	file, created, err := u.service.OpenBackup(r.PathValue("name"))
	serveArchive(w, r, file, created, err)
}
