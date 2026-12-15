package webui

import (
	"context"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"syncwarden/internal/backup"
	"syncwarden/internal/services"
	"syncwarden/internal/storage"
	"syncwarden/internal/syncing"
	"syncwarden/internal/version"
)

const testAdmin = "fixture-admin-password"
const testSecret = "fixture-source-secret"

type testWeb struct {
	*ui
	file         string
	adminSession services.Session
}

func emptyTestUI(t *testing.T) *testWeb {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	file := filepath.Join(t.TempDir(), "settings.json")
	auth, err := services.OpenAuth(file)
	if err != nil {
		t.Fatal(err)
	}
	logger := log.New(io.Discard, "", 0)
	u := &testWeb{ui: &ui{service: services.New(ctx, file, logger), auth: auth, log: logger}, file: file}
	t.Cleanup(func() {
		cancel()
		u.service.Wait()
	})
	return u
}

func testUI(t *testing.T) *testWeb {
	t.Helper()
	u := emptyTestUI(t)
	s, err := u.auth.Initialize(testAdmin)
	if err != nil {
		t.Fatal(err)
	}
	u.adminSession = s
	return u
}

func (u *testWeb) cookie() *http.Cookie {
	return &http.Cookie{Name: sessionCookie, Value: u.adminSession.ID}
}

func request(handler http.Handler, method, path string, form url.Values, cookie *http.Cookie, origin string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://syncwarden.local"+path, strings.NewReader(form.Encode()))
	if method == http.MethodPost {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if cookie != nil {
		r.AddCookie(cookie)
	}
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	return w
}

func formFor(t *testing.T, u *testWeb) url.Values {
	t.Helper()
	file, err := storage.OpenSettings(u.file)
	if err != nil {
		t.Fatal(err)
	}
	page := file.Page()
	form := url.Values{"csrf": {u.adminSession.CSRF}, "revision": {page.Revision}}
	for _, section := range page.Sections {
		for _, input := range section.Inputs {
			form.Set(input.Name, input.Value)
		}
	}
	return form
}

func endpointFormFor(t *testing.T, u *testWeb) url.Values {
	t.Helper()
	file, err := storage.OpenSettings(u.file)
	if err != nil {
		t.Fatal(err)
	}
	page := file.Endpoints()
	form := url.Values{"csrf": {u.adminSession.CSRF}, "revision": {page.Revision}}
	for _, card := range page.Cards {
		form.Add("endpoint", card.ID)
		form.Set("endpoint."+card.ID+".name", card.Name)
		for _, input := range card.Inputs {
			form.Set(input.Name, input.Value)
		}
	}
	return form
}

func saveAppDefaults(t *testing.T, u *testWeb) {
	t.Helper()
	form := formFor(t, u)
	form.Set("backup.password", "fixture-backup-password")
	if _, err := u.service.SaveSettings(form); err != nil {
		t.Fatal(err)
	}
}

func initialForm(t *testing.T, u *testWeb) url.Values {
	t.Helper()
	form := endpointFormFor(t, u)
	form.Set("endpoint.1.client_id", "source-fixture-id")
	form.Set("endpoint.1.client_secret", testSecret)
	form.Set("endpoint.1.password", "fixture-source-master-password")
	form.Set("endpoint.2.server", "https://destination.invalid")
	form.Set("endpoint.2.client_id", "destination-fixture-id")
	form.Set("endpoint.2.client_secret", "fixture-destination-secret")
	form.Set("endpoint.2.password", "fixture-destination-master-password")
	form.Set("endpoint.1.server", "https://vault.bitwarden.com")
	return form
}

func TestWebSetupAndConfigEdits(t *testing.T) {
	u := testUI(t)
	handler := u.handler()
	unauthenticated := request(handler, "GET", "/", nil, nil, "")
	if unauthenticated.Code != http.StatusSeeOther || unauthenticated.Header().Get("Location") != "/login" {
		t.Fatalf("unauthenticated status = %d, location = %q", unauthenticated.Code, unauthenticated.Header().Get("Location"))
	}
	page := request(handler, "GET", "/", nil, u.cookie(), "")
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Connect your vaults") ||
		!strings.Contains(page.Body.String(), "/assets/index.css") ||
		!strings.Contains(page.Body.String(), "/assets/index.js") ||
		!strings.Contains(page.Body.String(), `<a href="/" aria-current="page">`) {
		t.Fatalf("setup view: %d %s", page.Code, page.Body)
	}
	form := initialForm(t, u)
	if got := request(handler, "POST", "/endpoints", form, u.cookie(), "http://outside.invalid").Code; got != http.StatusForbidden {
		t.Fatalf("cross-origin form status = %d", got)
	}
	form.Set("csrf", "wrong")
	if got := request(handler, "POST", "/endpoints", form, u.cookie(), "").Code; got != http.StatusForbidden {
		t.Fatalf("invalid form token status = %d", got)
	}
	if _, err := os.Stat(u.file); !os.IsNotExist(err) {
		t.Fatalf("blocked request created config: %v", err)
	}
	form.Set("csrf", u.adminSession.CSRF)
	if res := request(handler, "POST", "/endpoints", form, u.cookie(), "http://syncwarden.local"); res.Code != http.StatusSeeOther {
		t.Fatalf("setup save: %d %s", res.Code, res.Body)
	}
	saveAppDefaults(t, u)
	cfg, err := storage.Load(u.file)
	if err != nil || cfg.Endpoints[0].ClientSecret != testSecret || cfg.Sync.Automatic {
		t.Fatalf("config was invalid or watcher started prematurely: %v", err)
	}
	stat, err := os.Stat(u.file)
	if err != nil || stat.Mode().Perm() != 0600 {
		t.Fatalf("configuration must have mode 0600: %v %v", stat, err)
	}
	page = request(handler, "GET", "/settings", nil, u.cookie(), "")
	if page.Code != http.StatusOK || strings.Contains(page.Body.String(), testSecret) ||
		!strings.Contains(page.Body.String(), "/assets/settings/settings.css") ||
		strings.Contains(page.Body.String(), "/assets/index.js") {
		t.Fatal("settings rendered with the wrong assets or exposed saved secrets")
	}
	if !strings.Contains(page.Body.String(), version.String()) {
		t.Fatal("settings did not show the application version")
	}
	if html := page.Body.String(); !strings.Contains(html, `<a href="/settings" aria-current="page">`) ||
		!strings.Contains(html, `class="retention-table"`) ||
		strings.Contains(html, `class="current-page"`) ||
		strings.Contains(html, "Manage vault connections, automatic sync, and backup retention.") {
		t.Fatal("settings header must highlight the Settings tab without a separate title or subtitle")
	}
	if got := request(handler, "POST", "/endpoints", form, u.cookie(), "").Code; got != http.StatusBadRequest {
		t.Fatalf("stale form status = %d", got)
	}
	page = request(handler, "GET", "/dashboard", nil, u.cookie(), "")
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Preview changes") {
		t.Fatalf("configured dashboard: %d %s", page.Code, page.Body)
	}
}

func TestEmbeddedPageAssets(t *testing.T) {
	handler := emptyTestUI(t).handler()
	for _, name := range []string{
		"shared/base.css", "shared/auth.css", "shared/navigation.js", "shared/favicon.svg", "index.css", "index.js",
		"shared/activity.css", "history/history.css", "history/history.js",
		"shared/charts.css",
		"backups/backups.css", "backups/backups.js",
		"settings/settings.css", "settings/settings.js", "endpoints/endpoints.js", "endpoints/certificates.js", "endpoints/endpoints.css", "login/login.css", "setup/setup.css", "password/password.css",
	} {
		res := request(handler, "GET", "/assets/"+name, nil, nil, "")
		kind := "text/css; charset=utf-8"
		if strings.HasSuffix(name, ".js") {
			kind = "text/javascript; charset=utf-8"
		} else if strings.HasSuffix(name, ".svg") {
			kind = "image/svg+xml"
		}
		if res.Code != http.StatusOK || res.Header().Get("Content-Type") != kind || res.Body.Len() == 0 {
			t.Errorf("asset %s returned status %d and content type %q", name, res.Code, res.Header().Get("Content-Type"))
		}
	}
	res := request(handler, "GET", "/assets/settings/settings.html", nil, nil, "")
	if res.Code != http.StatusNotFound {
		t.Errorf("template source returned status %d", res.Code)
	}
}

func TestSettingsPreserveSecretReferencesAndRejectInvalidDrafts(t *testing.T) {
	u := testUI(t)
	t.Setenv("SYNCWARDEN_FIXTURE_SECRET", testSecret)
	file := `{
  "endpoints": [{
    "server": "https://vault.bitwarden.com",
    "client_id": "source-id",
    "client_secret": {"env": "SYNCWARDEN_FIXTURE_SECRET"},
    "password": "fixture-source-pass",
    "cli": "custom-bw"
  },
  {
    "server": "https://destination.invalid",
    "client_id": "destination-id",
    "client_secret": "fixture-secret",
    "password": "fixture-destination-pass"
  }],
  "backup": {"retention_daily": 0, "retention_weekly": 0, "retention_monthly": 0}
}`
	if err := os.WriteFile(u.file, []byte(file), 0600); err != nil {
		t.Fatal(err)
	}
	form := formFor(t, u)
	form.Set("sync.poll_every", "nonsense")
	form.Set("destination.password", "replacement-secret")
	handler := u.handler()
	res := request(handler, "POST", "/settings", form, u.cookie(), "")
	if res.Code != http.StatusBadRequest || strings.Contains(res.Body.String(), "replacement-secret") {
		t.Fatalf("unexpected validation response: %d", res.Code)
	}
	unchanged, err := os.ReadFile(u.file)
	if err != nil || string(unchanged) != file {
		t.Fatal("invalid settings changed the configuration")
	}
	form.Set("sync.poll_every", "2m")
	form.Set("propagate_deletions", "on")
	form.Set("destination.password", "")
	if res = request(handler, "POST", "/settings", form, u.cookie(), ""); res.Code != http.StatusSeeOther {
		t.Fatalf("settings edit: %d %s", res.Code, res.Body)
	}
	t.Setenv("SYNCWARDEN_FIXTURE_SECRET", "rotated-environment-secret")
	cfg, err := storage.Load(u.file)
	if err != nil || cfg.Endpoints[0].ClientSecret != "rotated-environment-secret" ||
		cfg.Endpoints[0].CLI != "custom-bw" || cfg.Endpoints[1].Password != "fixture-destination-pass" ||
		cfg.Sync.PollEvery != 2*time.Minute || !cfg.Sync.PropagateDeletions || cfg.Sync.PropagateEdits {
		t.Fatalf("edit lost unrelated or referenced settings: %v", err)
	}
}

func TestWebOperationsAndWatcherReload(t *testing.T) {
	vaultAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Bitwarden-Client-Version") != "2025.12.0" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"version_header_missing"}`)
			return
		}
		switch r.URL.Path {
		case "/identity/connect/token":
			_, _ = io.WriteString(w, `{"access_token":"fixture","expires_in":300}`)
		case "/api/accounts/revision-date":
			_, _ = io.WriteString(w, "1")
		default:
			http.NotFound(w, r)
		}
	}))
	defer vaultAPI.Close()

	u := testUI(t)
	fakeCLI := filepath.Join(filepath.Dir(u.file), "bw-fixture")
	if err := os.WriteFile(fakeCLI, []byte(`#!/bin/sh
case "$1" in
  logout|lock|config|sync) exit 0 ;;
  login) printf '%s\n' 'You are logged in!' ;;
  --version) echo 2025.12.0 ;;
  unlock) echo fixture-session ;;
  list) echo '[]' ;;
  *) exit 1 ;;
esac
`), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(u.file, []byte(`{"endpoints":[{"cli":"./bw-fixture"},{"cli":"./bw-fixture"},{"cli":"./bw-fixture"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	form := initialForm(t, u)
	form.Set("endpoint.1.server", vaultAPI.URL)
	form.Set("endpoint.2.server", vaultAPI.URL)
	form.Set("endpoint.3.server", vaultAPI.URL)
	form.Set("endpoint.3.name", "Travel vault")
	form.Set("endpoint.3.client_id", "third-fixture-id")
	form.Set("endpoint.3.client_secret", "third-fixture-secret")
	form.Set("endpoint.3.password", "third-fixture-password")
	handler := u.handler()
	if res := request(handler, "POST", "/endpoints", form, u.cookie(), ""); res.Code != http.StatusSeeOther {
		t.Fatalf("save: %d %s", res.Code, res.Body)
	}
	saveAppDefaults(t, u)
	page := request(handler, "GET", "/endpoints", nil, u.cookie(), "")
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Travel vault") ||
		len(u.dashboard().Endpoints) != 3 {
		t.Fatal("the third endpoint or its name was not saved")
	}
	waitFor := func(ready func(dashboard) bool) dashboard {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			state := u.dashboard()
			if ready(state) {
				return state
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("dashboard did not update: %+v", u.dashboard())
		return dashboard{}
	}
	operate := func(action string) {
		t.Helper()
		values := url.Values{"csrf": {u.adminSession.CSRF}, "action": {action}}
		if res := request(handler, "POST", "/operations", values, u.cookie(), ""); res.Code != http.StatusSeeOther {
			t.Fatalf("start %s: %d %s", action, res.Code, res.Body)
		}
	}
	operate("doctor")
	waitFor(func(d dashboard) bool {
		return d.Diagnostics != nil && d.Diagnostics.Status == "success" && len(d.Diagnostics.Checks) == 15
	})
	values := url.Values{"csrf": {u.adminSession.CSRF}, "action": {"preview"}}
	res := request(handler, "POST", "/operations", values, u.cookie(), "")
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), "No additions planned.") {
		t.Fatalf("preview: %d %s", res.Code, res.Body)
	}
	preview := u.dashboard()
	if !preview.Backup.Created.IsZero() || len(preview.Runs) != 0 || preview.LatestSync != nil || preview.Active != "" {
		t.Fatal("preview created an archive, appeared in activity, or stayed active after completion")
	}
	for _, name := range []string{"last-run.json", "web-history.json"} {
		if _, err := os.Stat(filepath.Join(u.service.Snapshot().Config.Sync.MetadataDir(), name)); !os.IsNotExist(err) {
			t.Fatalf("preview wrote %s: %v", name, err)
		}
	}
	res = request(handler, "POST", "/backups", url.Values{"csrf": {u.adminSession.CSRF}}, u.cookie(), "")
	if res.Code != http.StatusSeeOther || res.Header().Get("Location") != "/backups" {
		t.Fatalf("start backup from Backups page: %d %s", res.Code, res.Body)
	}
	d := waitFor(func(d dashboard) bool { return len(d.Runs) == 1 && d.Runs[0].BackupCreated && d.Active == "" })
	role := syncing.EndpointRoles(u.service.Snapshot().Config)[2]
	name := d.Backup.Archives[role]
	res = request(handler, "GET", "/backups/archive/"+name, nil, u.cookie(), "")
	if res.Code != http.StatusOK || !strings.Contains(res.Header().Get("Content-Disposition"), ".swb") {
		t.Fatalf("encrypted backup download: %d", res.Code)
	}
	downloaded := filepath.Join(t.TempDir(), "downloaded.swb")
	if err := os.WriteFile(downloaded, res.Body.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	if err := backup.Verify(downloaded, "fixture-backup-password"); err != nil {
		t.Fatalf("downloaded archive failed verification: %v", err)
	}
	files, err := backup.Archives(u.service.Snapshot().Config.Backup.Directory)
	if err != nil {
		t.Fatal(err)
	}
	points, err := backup.RecoveryPoints(u.service.Snapshot().Config.Sync.BackupMetadataDir(), files)
	if err != nil || len(points) != 1 || points[0].Expected != 3 {
		t.Fatalf("expected a complete three-vault recovery point: %+v %v", points, err)
	}
	bundle := request(handler, "GET", "/backups/set/"+points[0].ID, nil, u.cookie(), "")
	if bundle.Code != http.StatusNotFound {
		t.Fatalf("the set download route should be gone: %d", bundle.Code)
	}
	formerRole := "endpoint-" + strings.Repeat("f", 32)
	formerArchive := strings.Replace(name, role, formerRole, 1)
	if err := os.WriteFile(filepath.Join(u.service.Snapshot().Config.Backup.Directory, formerArchive), res.Body.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	page = request(handler, "GET", "/backups", nil, u.cookie(), "")
	if html := page.Body.String(); page.Code != http.StatusOK || strings.Count(html, ">Download</button>") != 4 ||
		!strings.Contains(html, "Unconfigured vault") || !strings.Contains(html, "Last complete set") ||
		!strings.Contains(html, "Verified ·") || !strings.Contains(html, "Backup storage") ||
		strings.Count(html, ">Restore</button>") != 4 || strings.Contains(html, "Verify archive") ||
		strings.Count(html, `class="archive-item"`) != 4 || strings.Contains(html, `name="group"`) ||
		strings.Contains(html, "/backups/set/") {
		t.Fatalf("expected all retained archives on Backups page: %d %s", page.Code, html)
	}
	page = request(handler, "GET", "/backups?vault="+formerRole, nil, u.cookie(), "")
	if html := page.Body.String(); page.Code != http.StatusOK || strings.Count(html, ">Download</button>") != 1 ||
		!strings.Contains(html, "/backups/archive/"+formerArchive) {
		t.Fatalf("expected only archives for the selected vault: %d %s", page.Code, html)
	}
	if res := request(handler, "GET", "/backups/archive/"+formerArchive, nil, u.cookie(), ""); res.Code != http.StatusOK {
		t.Fatalf("expected a retained archive from an unconfigured vault to remain downloadable: %d", res.Code)
	}
	if res := request(handler, "GET", "/backups/archive/last-backup.json", nil, u.cookie(), ""); res.Code != http.StatusNotFound {
		t.Fatalf("expected download route to reject files outside the archive format: %d", res.Code)
	}
	restoreURL := "/backups/archive/" + name + "/restore"
	if res := request(handler, "GET", restoreURL, nil, u.cookie(), ""); res.Code != http.StatusOK ||
		!strings.Contains(res.Body.String(), `value="`+role+`" selected`) {
		t.Fatalf("expected Restore to preselect the original vault: %d %s", res.Code, res.Body)
	}
	if res := request(handler, "POST", restoreURL, url.Values{
		"csrf": {u.adminSession.CSRF}, "destination": {role}, "action": {"restore"}, "approval": {"invalid"},
	}, u.cookie(), ""); res.Code != http.StatusConflict ||
		!strings.Contains(res.Body.String(), "Preview the restore again") {
		t.Fatalf("expected unapproved restores to be rejected: %d %s", res.Code, res.Body)
	}
	if err := os.WriteFile(filepath.Join(u.service.Snapshot().Config.Backup.Directory, formerArchive), []byte("corrupt archive"), 0600); err != nil {
		t.Fatal(err)
	}
	operate("sync")
	dashboardAfterSync := waitFor(func(d dashboard) bool { return !d.LastSync.IsZero() })
	if latest := dashboardAfterSync.LatestSync; latest == nil || latest.Kind != "Manual sync" {
		t.Fatalf("unexpected latest sync: %+v", latest)
	}
	page = request(handler, "GET", "/backups?vault="+formerRole, nil, u.cookie(), "")
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Verification failed") {
		t.Fatalf("expected the corrupted retained archive to be flagged automatically: %d %s", page.Code, page.Body)
	}
	page = request(handler, "GET", "/dashboard", nil, u.cookie(), "")
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `id="latest-sync-title"`) ||
		strings.Contains(page.Body.String(), "No additions planned.") {
		t.Fatalf("dashboard summary or preview isolation: %d %s", page.Code, page.Body)
	}

	operate("resume")
	waitFor(func(d dashboard) bool {
		return !d.LastChecked.IsZero() && len(d.Runs) == 3 && d.Runs[0].Kind == "Automatic sync" && d.Runs[0].Status == "success"
	})
	page = request(handler, "GET", "/dashboard", nil, u.cookie(), "")
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Watching for changes") ||
		strings.Contains(page.Body.String(), "Watching every") {
		t.Fatalf("watcher status should omit the configured poll interval: %d %s", page.Code, page.Body)
	}
	operate("pause")
	cfg, err := storage.Load(u.file)
	if err != nil || cfg.Sync.Automatic || u.dashboard().Automatic {
		t.Fatalf("watcher was not paused persistently: %v", err)
	}
}
