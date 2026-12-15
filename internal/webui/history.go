package webui

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	"syncwarden/internal/services"
	"syncwarden/internal/storage"
	"syncwarden/internal/syncing"
)

const operationsPerPage = 25

type historyOperation struct {
	services.RunSummary
	Type, Trigger, Result string
	Latency               []historyLatency
}

type historyLatency struct {
	Name   string
	Millis int64
	OK     bool
}

func operationFromRun(run services.RunSummary) historyOperation {
	op := historyOperation{RunSummary: run, Type: run.Kind}
	switch run.Kind {
	case "Manual sync":
		op.Type, op.Trigger = "Sync", "Manual"
	case "Automatic sync":
		op.Type, op.Trigger = "Sync", "Automatic"
	case "Manual backup":
		op.Type, op.Trigger = "Backup", "Manual"
	case "Scheduled backup":
		op.Type, op.Trigger = "Backup", "Automatic"
	case "Conflict resolution", "Restore":
		op.Trigger = "Manual"
	}
	switch {
	case run.Status != "success":
		op.Result = "Failed"
	case run.Conflicts > 0 || run.Deferred > 0 || run.RecoveredErrors > 0:
		op.Result = "Partial"
	default:
		op.Result = "Successful"
	}
	return op
}

func (o historyOperation) Outcome() string {
	switch {
	case o.Conflicts > 0:
		return fmt.Sprintf("%d to review", o.Conflicts)
	case o.Type == "Restore" && o.Items == 1:
		return "1 item restored"
	case o.Type == "Restore" && o.Items > 1:
		return fmt.Sprintf("%d items restored", o.Items)
	case o.Items+o.Updates == 1:
		return "1 item transferred"
	case o.Items+o.Updates > 1:
		return fmt.Sprintf("%d items transferred", o.Items+o.Updates)
	case o.Trashed > 0:
		return fmt.Sprintf("%d moved to Trash", o.Trashed)
	case o.HasChanges():
		return "Changes applied"
	case o.Deferred > 0:
		return fmt.Sprintf("%d deferred", o.Deferred)
	case o.BackupCreated:
		return "Backup saved"
	case o.Result == "Failed":
		return "—"
	case o.Type == "Revision check":
		return "Revisions checked"
	default:
		return "No changes"
	}
}

func (o historyOperation) healthOperation() bool {
	return o.Type == "Sync" || o.Type == "Revision check"
}

func operationFromCheck(check services.RevisionCheck, names map[string]string) historyOperation {
	stage := "endpoint revisions"
	status := "success"
	if !check.OK() {
		status = "error"
	}
	run := services.RunSummary{Kind: "Revision check", Status: status, Finished: check.Finished, Stage: stage}
	var latency []historyLatency
	for _, sample := range check.Samples {
		run.Duration += float64(sample.Millis) / 1000
		if sample.Recovered {
			run.RecoveredErrors++
		}
		latency = append(latency, historyLatency{names[sample.Role], sample.Millis, sample.OK})
	}
	op := operationFromRun(run)
	op.Trigger, op.Latency = "Automatic", latency
	return op
}

type operationFilters struct {
	Type, Trigger, Status, Outcome string
}

func (f operationFilters) match(o historyOperation) bool {
	if f.Trigger != "" && o.Trigger != f.Trigger || f.Status != "" && o.Result != f.Status {
		return false
	}
	switch f.Type {
	case "Sync and checks":
		if !o.healthOperation() {
			return false
		}
	default:
		if f.Type != "" && o.Type != f.Type {
			return false
		}
	}
	switch f.Outcome {
	case "changes":
		return o.HasChanges()
	case "conflicts":
		return o.Conflicts > 0
	case "idle":
		return o.IdleCheck()
	case "backup":
		return o.IsBackup()
	default:
		return true
	}
}

func readOperationFilters(q url.Values) operationFilters {
	f := operationFilters{}
	switch q.Get("filter") {
	case "sync":
		f.Type = "Sync and checks"
	case "backup":
		f.Outcome = "backup"
	case "error":
		f.Status = "Failed"
	case "changes", "conflicts", "idle":
		f.Outcome = q.Get("filter")
	}
	switch q.Get("type") {
	case "Sync and checks", "Sync", "Revision check", "Backup", "Conflict resolution", "Restore":
		f.Type = q.Get("type")
	}
	switch q.Get("trigger") {
	case "Manual", "Automatic":
		f.Trigger = q.Get("trigger")
	}
	switch q.Get("status") {
	case "Successful", "Partial", "Failed":
		f.Status = q.Get("status")
	}
	switch q.Get("outcome") {
	case "changes", "conflicts", "idle", "backup":
		f.Outcome = q.Get("outcome")
	}
	return f
}

type historyPage struct {
	Filters                         operationFilters
	Operations                      []historyOperation
	Total, Page, Pages, First, Last int
	Previous, Next                  string
	Metrics                         historyMetrics
}

func (u *ui) showHistory(w http.ResponseWriter, r *http.Request) {
	view := historyFromState(u.service.Snapshot(), r.URL.Query(), time.Now())
	u.render(w, r, http.StatusOK, "history", pageData{History: view})
}

func historyFromState(state services.State, query url.Values, now time.Time) historyPage {
	cfg, runs, checks := state.Config, state.Runs, state.Checks

	operations := make([]historyOperation, 0, len(runs)+len(checks))
	for _, run := range runs {
		operations = append(operations, operationFromRun(run))
	}
	names := endpointNames(cfg)
	for _, check := range checks {
		operations = append(operations, operationFromCheck(check, names))
	}
	slices.SortStableFunc(operations, func(a, b historyOperation) int { return b.Finished.Compare(a.Finished) })
	view := historyPage{Filters: readOperationFilters(query), Metrics: buildHistoryMetrics(cfg, now, operations, checks)}
	for _, operation := range operations {
		if view.Filters.match(operation) {
			view.Operations = append(view.Operations, operation)
		}
	}
	view.Total = len(view.Operations)
	view.Pages = max(1, (view.Total+operationsPerPage-1)/operationsPerPage)
	page, _ := strconv.Atoi(query.Get("page"))
	view.Page = min(max(page, 1), view.Pages)
	start := (view.Page - 1) * operationsPerPage
	view.Last = min(start+operationsPerPage, view.Total)
	view.Operations = view.Operations[start:view.Last]
	if view.Total > 0 {
		view.First = start + 1
	}
	if view.Page > 1 {
		query.Set("page", strconv.Itoa(view.Page-1))
		view.Previous = "/history?" + query.Encode() + "#operations"
	}
	if view.Page < view.Pages {
		query.Set("page", strconv.Itoa(view.Page+1))
		view.Next = "/history?" + query.Encode() + "#operations"
	}
	return view
}

func endpointNames(cfg storage.Config) map[string]string {
	names := make(map[string]string, len(cfg.Endpoints))
	for i, role := range syncing.EndpointRoles(cfg) {
		names[role] = cfg.Endpoints[i].Name
	}
	return names
}
