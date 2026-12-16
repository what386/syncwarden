// Package webui serves the Syncwarden administration interface.
package webui

import (
	"bytes"
	"context"
	"crypto/subtle"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"syncwarden/internal/backup"
	"syncwarden/internal/services"
	"syncwarden/internal/storage"
	"syncwarden/internal/syncing"
	"syncwarden/internal/version"
)

//go:embed pages
var assets embed.FS

var pages = template.Must(template.New("pages").Funcs(template.FuncMap{
	"appVersion": version.String,
	"date": func(t time.Time) string {
		if t.IsZero() {
			return "—"
		}
		return t.UTC().Format("Jan 2, 2006 · 15:04 UTC")
	},
	"stage":     func(stage string) string { return strings.ReplaceAll(stage, "_", " ") },
	"syncPhase": syncPhase,
	"duration":  func(seconds float64) string { return fmt.Sprintf("%.1f s", seconds) },
	"sum":       func(a, b int) int { return a + b },
	"serverLabel": func(server string) string {
		if _, address, ok := strings.Cut(server, "://"); ok {
			return address
		}
		return server
	},
}).ParseFS(assets, "pages/*.html", "pages/*/*.html"))

func syncPhase(stage string) string {
	switch stage {
	case "plan":
		return "Comparing vaults"
	case "backup":
		return "Checking backups"
	case "create_folders":
		return "Creating folders"
	case "edit_items":
		return "Updating items"
	case "create_items":
		return "Copying items"
	case "trash_items":
		return "Moving linked items to Trash"
	case "create_attachments":
		return "Copying attachments"
	case "retention":
		return "Checking backup retention"
	case "done":
		return "Finishing sync"
	}
	switch {
	case strings.HasSuffix(stage, "_login"):
		return "Connecting"
	case strings.HasSuffix(stage, "_snapshot"):
		return "Reading vault items"
	case strings.HasSuffix(stage, "_attachments"):
		return "Checking attachments"
	default:
		return "Preparing sync"
	}
}

type dashboardEndpoint struct {
	Name, Server, BackupRole, EditURL string
	ArchiveSize                       string
	ArchiveName                       string
	Result                            *syncing.EndpointResult
	LastReceived                      time.Time
	Inventory                         *syncing.Inventory
	Probe                             *services.RevisionSample
	ProbedAt                          time.Time
}

type dashboard struct {
	Configured, Automatic, BackupEnabled, BackupDue        bool
	ConfigError, WatchError, RunError, Active, BackupError string
	Cadence                                                string
	Endpoints                                              []dashboardEndpoint
	LastChecked, LastSync                                  time.Time
	Backup                                                 backup.SnapshotSet
	Runs                                                   []services.RunSummary
	LatestSync                                             *services.RunSummary
	LastTransfer                                           time.Time
	LinkedPropagation                                      bool
	ConflictCount                                          int
	Diagnostics                                            *services.DoctorReport
	Syncing                                                bool
	SyncProgress                                           syncing.SyncProgress
	NextCheck, NextBackup                                  time.Time
	LastProbe                                              *services.RevisionCheck
	Retention                                              []storage.Rule
	Overview                                               overviewMetrics
}

func (u *ui) dashboard() dashboard { return dashboardFromState(u.service.Snapshot()) }

func dashboardFromState(state services.State) dashboard {
	cfg, checks := state.Config, state.Checks
	d := dashboard{
		Configured: state.Configured, ConfigError: state.ConfigError,
		Automatic: cfg.Sync.Automatic, LastChecked: state.LastChecked, WatchError: state.WatchError,
		Active: state.Active, RunError: state.RunError, Syncing: state.Syncing, SyncProgress: state.SyncProgress,
		NextCheck: state.NextCheck, Runs: state.Runs, LastSync: state.LastSync,
		LastTransfer: state.LastTransfer, Diagnostics: state.Diagnostics,
	}
	if !d.Configured {
		return d
	}
	roles := syncing.EndpointRoles(cfg)
	now := time.Now()
	if len(checks) > 0 {
		d.LastProbe = &checks[0]
	}
	d.Overview.loadSync(d.Runs, checks, now)
	d.LinkedPropagation = cfg.Sync.PropagateEdits || cfg.Sync.PropagateDeletions
	for _, run := range d.Runs {
		if run.LinksChecked {
			d.ConflictCount = run.Conflicts
			break
		}
	}
	for _, run := range d.Runs {
		if run.IsFullSync() {
			d.LatestSync = &run
			break
		}
	}
	for i, endpoint := range cfg.Endpoints {
		card := dashboardEndpoint{
			Name: endpoint.Name, Server: endpoint.Server, BackupRole: roles[i],
			EditURL: fmt.Sprintf("/endpoints#endpoint-%d", i+1),
		}
		if d.LatestSync != nil {
			card.Result = d.LatestSync.EndpointResult(card.BackupRole)
		}
		for _, run := range d.Runs {
			for _, inventory := range run.Inventories {
				if inventory.Role == card.BackupRole {
					card.Inventory = &inventory
					break
				}
			}
			if card.Inventory != nil {
				break
			}
		}
		for _, check := range checks {
			for _, sample := range check.Samples {
				if sample.Role == card.BackupRole {
					card.Probe = &sample
					card.ProbedAt = check.Finished
					break
				}
			}
			if card.Probe != nil {
				break
			}
		}
		if card.Result == nil || !card.Result.HasTransfers() {
			for _, run := range d.Runs {
				if !run.IsFullSync() {
					continue
				}
				if result := run.EndpointResult(card.BackupRole); result != nil && result.HasTransfers() {
					card.LastReceived = run.Finished
					break
				}
			}
		}
		d.Endpoints = append(d.Endpoints, card)
	}
	d.Overview.loadTransfers(d.Runs, d.Endpoints, now)
	for _, run := range d.Runs {
		if (run.Stage == "backup" || run.Stage == "retention" || run.Kind == "Manual backup" || run.Kind == "Scheduled backup") && run.Status == "error" {
			d.BackupError = "Backup operation failed at " + strings.ReplaceAll(run.Stage, "_", " ") + "."
			break
		}
		if run.BackupCreated {
			break
		}
	}
	d.BackupEnabled = cfg.Backup.Enabled()
	d.Cadence = cfg.Backup.Cadence()
	d.Retention = cfg.Backup.Rules
	if d.BackupEnabled {
		inventory := services.ReadBackups(cfg, now, false)
		d.Backup, d.BackupDue, d.NextBackup = inventory.Latest, inventory.Due, inventory.Next
		d.Overview.ArchiveError = inventory.ArchiveError
		d.Overview.loadArchives(inventory.Archives, d.Endpoints, now)
		for i := range d.Endpoints {
			role := d.Endpoints[i].BackupRole
			if size, ok := inventory.LatestSizes[role]; ok {
				d.Endpoints[i].ArchiveSize = archiveSize(size)
				d.Endpoints[i].ArchiveName = d.Backup.Archives[role]
			}
		}
	}
	return d
}

func archiveSize(size int64) string {
	switch {
	case size >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(size)/(1<<30))
	case size >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(size)/(1<<20))
	case size >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(size)/(1<<10))
	default:
		return fmt.Sprintf("%d B", size)
	}
}

type ui struct {
	service *services.Service
	auth    *services.Auth
	log     *log.Logger
}

type pageData struct {
	Page, CSRF, Error  string
	Dashboard          dashboard
	History            historyPage
	Backups            backupsPage
	Restore            restorePage
	Preview            *syncing.Report
	Resolution         bool
	Settings           storage.SettingsPage
	Endpoints          storage.EndpointsPage
	PasswordChanged    bool
	CertificateMessage string
	CertificateError   string
}

func Serve(ctx context.Context, file, addr string, logger *log.Logger) error {
	file, err := storage.FilePath(file)
	if err != nil {
		return err
	}
	auth, err := services.OpenAuth(file)
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	u := &ui{service: services.New(ctx, file, logger), auth: auth, log: logger}
	server := &http.Server{
		Handler: u.handler(), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 20 * time.Second, IdleTimeout: 60 * time.Second,
	}
	done := make(chan error, 1)
	go func() {
		logger.Printf("Web UI listening on %s", listener.Addr())
		done <- server.Serve(listener)
	}()
	select {
	case <-ctx.Done():
	case err = <-done:
	}
	cancel()
	shutdown, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	if shutdownErr := server.Shutdown(shutdown); shutdownErr != nil {
		_ = server.Close()
	}
	// Synchronize with handlers before waiting for workers they may have started.
	u.service.Wait()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (u *ui) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", u.showDashboard)
	mux.HandleFunc("GET /dashboard", func(w http.ResponseWriter, r *http.Request) {
		u.render(w, r, http.StatusOK, "dashboard", pageData{Dashboard: u.dashboard()})
	})
	mux.HandleFunc("GET /endpoints", u.showEndpoints)
	mux.HandleFunc("GET /history", u.showHistory)
	mux.HandleFunc("GET /backups", u.showBackups)
	mux.HandleFunc("POST /backups", u.startBackup)
	mux.HandleFunc("POST /endpoints", u.updateEndpoints)
	mux.HandleFunc("GET /settings", u.showSettings)
	mux.HandleFunc("POST /settings", u.saveSettings)
	mux.HandleFunc("POST /endpoints/test", u.testEndpointConnection)
	mux.HandleFunc("POST /settings/certificates", u.uploadCertificate)
	mux.HandleFunc("POST /settings/certificates/remove", u.removeCertificate)
	mux.HandleFunc("POST /operations", u.operate)
	mux.HandleFunc("GET /backups/{vault}", u.download)
	mux.HandleFunc("GET /backups/archive/{name}", u.downloadArchive)
	mux.HandleFunc("GET /backups/archive/{name}/restore", u.restorePage)
	mux.HandleFunc("POST /backups/archive/{name}/restore", u.restorePage)
	mux.HandleFunc("GET /profile/password", u.showPassword)
	mux.HandleFunc("POST /profile/password", u.changePassword)
	mux.HandleFunc("POST /logout", u.signOut)

	public := http.NewServeMux()
	public.HandleFunc("GET /setup", u.showSetup)
	public.HandleFunc("POST /setup", u.setup)
	public.HandleFunc("GET /login", u.showLogin)
	public.HandleFunc("POST /login", u.login)
	public.HandleFunc("GET /assets/{name...}", asset)
	public.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if u.session(r).ID != "" {
			mux.ServeHTTP(w, r)
			return
		}
		if r.URL.Path == "/dashboard" || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
			http.Error(w, "Sign in to use Syncwarden.", http.StatusUnauthorized)
			return
		}
		if u.auth.Initialized() {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
		} else {
			http.Redirect(w, r, "/setup", http.StatusSeeOther)
		}
	})
	protected := http.NewCrossOriginProtection().Handler(public)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		// Keep the Origin header on same-origin form posts, including plain HTTP.
		w.Header().Set("Referrer-Policy", "same-origin")
		protected.ServeHTTP(w, r)
	})
}

func asset(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var kind string
	switch path.Ext(name) {
	case ".css":
		kind = "text/css; charset=utf-8"
	case ".js":
		kind = "text/javascript; charset=utf-8"
	case ".svg":
		kind = "image/svg+xml"
	}
	if kind == "" || !fs.ValidPath(name) {
		http.NotFound(w, r)
		return
	}
	data, err := assets.ReadFile("pages/" + name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", kind)
	_, _ = w.Write(data)
}

func (u *ui) render(w http.ResponseWriter, r *http.Request, status int, name string, data pageData) {
	data.Page = name
	if data.CSRF == "" {
		data.CSRF = u.session(r).CSRF
	}
	var buf bytes.Buffer
	if err := pages.ExecuteTemplate(&buf, name, data); err != nil {
		u.log.Printf("Render %s: %v", name, err)
		http.Error(w, "Could not render page.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = buf.WriteTo(w)
}

func parseForm(w http.ResponseWriter, r *http.Request, token string) bool {
	return parseFormSize(w, r, token, 64<<10)
}

func parseFormSize(w http.ResponseWriter, r *http.Request, token string, limit int64) bool {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form.", http.StatusBadRequest)
		return false
	}
	return checkFormToken(w, token, r.PostForm.Get("csrf"))
}

func checkFormToken(w http.ResponseWriter, token, submitted string) bool {
	if token == "" || subtle.ConstantTimeCompare([]byte(token), []byte(submitted)) != 1 {
		http.Error(w, "Invalid form token. Reload the page and try again.", http.StatusForbidden)
		return false
	}
	return true
}

func (u *ui) showDashboard(w http.ResponseWriter, r *http.Request) {
	u.render(w, r, http.StatusOK, "index", pageData{Dashboard: u.dashboard()})
}

func (u *ui) endpointsData() pageData {
	page, err := u.service.ReadEndpoints()
	if err != nil {
		return pageData{Error: err.Error()}
	}
	return pageData{Endpoints: page}
}

func (u *ui) showEndpoints(w http.ResponseWriter, r *http.Request) {
	data := u.endpointsData()
	data.Endpoints.Saved = r.URL.Query().Get("saved") == "1"
	u.render(w, r, http.StatusOK, "endpoints", data)
}

func (u *ui) updateEndpoints(w http.ResponseWriter, r *http.Request) {
	if !parseFormSize(w, r, u.session(r).CSRF, 4<<20) {
		return
	}
	page, err := u.service.SaveEndpoints(r.PostForm)
	if err != nil {
		u.render(w, r, http.StatusBadRequest, "endpoints", pageData{Endpoints: page, Error: err.Error()})
		return
	}
	http.Redirect(w, r, "/endpoints?saved=1", http.StatusSeeOther)
}

func (u *ui) showSettings(w http.ResponseWriter, r *http.Request) {
	data := u.settingsData()
	data.Settings.Saved = r.URL.Query().Get("saved") == "1"
	switch r.URL.Query().Get("certificate") {
	case "uploaded":
		data.CertificateMessage = "Certificate uploaded."
	case "removed":
		data.CertificateMessage = "Certificate removed."
	}
	u.render(w, r, http.StatusOK, "settings", data)
}

func (u *ui) settingsData() pageData {
	page, err := u.service.ReadSettings()
	if err != nil {
		return pageData{Error: err.Error()}
	}
	return pageData{Settings: page}
}

func (u *ui) saveSettings(w http.ResponseWriter, r *http.Request) {
	if !parseForm(w, r, u.session(r).CSRF) {
		return
	}
	page, err := u.service.SaveSettings(r.PostForm)
	if err != nil {
		u.render(w, r, http.StatusBadRequest, "settings", pageData{Settings: page, Error: err.Error()})
		return
	}
	http.Redirect(w, r, "/settings?saved=1", http.StatusSeeOther)
}

func (u *ui) operate(w http.ResponseWriter, r *http.Request) {
	if !parseForm(w, r, u.session(r).CSRF) {
		return
	}
	action := r.PostForm.Get("action")
	if action == "preview" || action == "inspect-conflicts" || action == "resolve-conflict" {
		var report syncing.Report
		var err error
		name := "preview-result"
		switch action {
		case "preview":
			report, err = u.service.Preview(r.Context())
		case "inspect-conflicts":
			name = "conflict-result"
			report, err = u.service.InspectConflicts(r.Context())
		case "resolve-conflict":
			name = "conflict-result"
			group, parseErr := strconv.Atoi(r.PostForm.Get("group"))
			if parseErr != nil || group < 1 || r.PostForm.Get("version") == "" || r.PostForm.Get("stamp") == "" {
				http.Error(w, "Choose a current item version.", http.StatusBadRequest)
				return
			}
			choice := syncing.ConflictChoice{Group: group, Version: r.PostForm.Get("version"), Stamp: r.PostForm.Get("stamp")}
			report, err = u.service.ResolveConflict(r.Context(), choice)
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		u.render(w, r, http.StatusOK, name, pageData{Preview: &report, Resolution: action == "resolve-conflict"})
		return
	}
	var err error
	switch action {
	case "pause", "resume":
		err = u.service.SetAutomaticSync(action == "resume")
	default:
		err = u.service.Start(action)
	}
	if err != nil {
		u.render(w, r, http.StatusConflict, "index", pageData{Dashboard: u.dashboard(), Error: err.Error()})
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (u *ui) download(w http.ResponseWriter, r *http.Request) {
	file, created, err := u.service.OpenLatestBackup(r.PathValue("vault"))
	serveArchive(w, r, file, created, err)
}

func serveArchive(w http.ResponseWriter, r *http.Request, file *os.File, created time.Time, err error) {
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer file.Close()
	name := filepath.Base(file.Name())
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeContent(w, r, name, created, file)
}
