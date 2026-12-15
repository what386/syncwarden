package webui

import (
	"bytes"
	"net/url"
	"strings"
	"testing"
	"time"

	"syncwarden/internal/services"
	"syncwarden/internal/storage"
	"syncwarden/internal/syncing"
)

func TestDashboardSeparatesChecksFromSyncActivity(t *testing.T) {
	now := time.Now().UTC()
	cfg := storage.Config{Endpoints: []storage.Endpoint{
		{Name: "Source", Account: storage.Account{Server: "https://source.example.test"}},
		{Name: "Target", Account: storage.Account{Server: "https://target.example.test"}},
	}}
	roles := syncing.EndpointRoles(cfg)
	state := services.State{Config: cfg, Configured: true}
	renderDashboard := func() string {
		t.Helper()
		var output bytes.Buffer
		if err := pages.ExecuteTemplate(&output, "dashboard", pageData{Dashboard: dashboardFromState(state)}); err != nil {
			t.Fatal(err)
		}
		return output.String()
	}
	if html := renderDashboard(); strings.Count(html, "Awaiting first sync") != 1 {
		t.Fatal("expected one first-sync message")
	}
	state.LastChecked = now
	state.Active, state.Syncing = "Manual sync", true
	state.SyncProgress = syncing.SyncProgress{Stage: "create_items", Endpoint: "Target",
		VaultsChecked: 2, ItemsChecked: 6, PlanReady: true, ChangesPlanned: 4, ChangesApplied: 1}
	if html := renderDashboard(); !strings.Contains(html, `class="topology-hub is-syncing"`) ||
		!strings.Contains(html, "Syncing</h2>") || !strings.Contains(html, "Copying items · Target") ||
		!strings.Contains(html, "6 items checked") || !strings.Contains(html, "1 of 4 changes applied") ||
		!strings.Contains(html, `<progress aria-label="Changes applied" max="4" value="1">`) ||
		strings.Contains(html, "Manual sync in progress") {
		t.Fatal("expected live sync progress in the diagram")
	}
	state.Active, state.Syncing = "", false
	state.LastSync, state.LastTransfer = now, now
	state.Runs = []services.RunSummary{
		{Kind: "Scheduled backup", Finished: now.Add(time.Minute), Status: "success", BackupCreated: true},
		{Kind: "Manual sync", Finished: now, Status: "success", Items: 2,
			EndpointResults: []syncing.EndpointResult{{Role: roles[0], Items: 2}, {Role: roles[1]}}},
	}
	html := renderDashboard()
	if strings.Contains(html, "topology-hub is-syncing") || !strings.Contains(html, "Latest sync successful") ||
		!strings.Contains(html, "Last transfer") || !strings.Contains(html, "<strong>2</strong> items") ||
		!strings.Contains(html, "No incoming transfers") || !strings.Contains(html, "/endpoints#endpoint-2") {
		t.Fatal("expected the latest successful sync and its counts")
	}
	_, diagram, _ := strings.Cut(html, `class="topology-hub"`)
	hub, _, ok := strings.Cut(diagram, `class="vault-nodes"`)
	if !ok || strings.Contains(hub, "transfer-counts") {
		t.Fatal("expected transfer counts to appear only in the endpoint cards")
	}
	state.Runs = append([]services.RunSummary{{Kind: "Automatic sync", Finished: now.Add(time.Minute), Status: "success",
		EndpointResults: []syncing.EndpointResult{{Role: roles[0]}, {Role: roles[1]}}}}, state.Runs...)
	if page := dashboardFromState(state); !page.Endpoints[0].LastReceived.Equal(now) || !page.Endpoints[1].LastReceived.IsZero() {
		t.Fatal("a no-op sync obscured the previous incoming transfer")
	}
	state.Runs = append([]services.RunSummary{{Kind: "Automatic sync", Status: "error", Stage: "create_items",
		Finished: now.Add(2 * time.Minute), Folders: 1,
		EndpointResults: []syncing.EndpointResult{{Role: roles[0], Folders: 1, Failed: true}}}}, state.Runs...)
	if html := renderDashboard(); strings.Contains(html, "Recent activity") || !strings.Contains(html, "Latest sync failed") ||
		!strings.Contains(html, "<strong>1</strong> folder") || !strings.Contains(html, "Transfer stopped") ||
		!strings.Contains(html, "Not reached") {
		t.Fatal("expected the failed sync and verified transfer counts")
	}
	var output bytes.Buffer
	page := historyFromState(state, url.Values{"filter": {"error"}}, now.Add(3*time.Minute))
	if err := pages.ExecuteTemplate(&output, "history", pageData{History: page}); err != nil {
		t.Fatal(err)
	}
	if html := output.String(); !strings.Contains(html, "Failed at create items") || !strings.Contains(html, `value="Failed" selected`) {
		t.Fatal("expected failures on the History page")
	}
}
