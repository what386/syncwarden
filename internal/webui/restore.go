package webui

import (
	"errors"
	"net/http"
	"os"

	"syncwarden/internal/services"
	"syncwarden/internal/syncing"
)

type restorePage struct {
	services.RestoreOptions
	Archive, Destination, Approval string
	DestinationName                string
	Preview                        *syncing.RestorePreview
	Result                         *syncing.Report
}

func (u *ui) restorePage(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	options, err := u.service.RestoreOptions(name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	view := restorePage{RestoreOptions: options, Archive: name}
	for _, option := range view.Destinations {
		if option.Role == view.SourceRole {
			view.Destination = option.Role
		}
	}
	if r.Method == http.MethodGet {
		u.render(w, r, http.StatusOK, "restore", pageData{Restore: view})
		return
	}
	if !parseForm(w, r, u.session(r).CSRF) {
		return
	}
	view.Destination = r.PostForm.Get("destination")
	for _, option := range options.Destinations {
		if option.Role == view.Destination {
			view.DestinationName = option.Name
			break
		}
	}
	status := http.StatusOK
	switch r.PostForm.Get("action") {
	case "preview":
		var preview syncing.RestorePreview
		preview, view.Approval, err = u.service.PreviewRestore(r.Context(), name, view.Destination)
		if err == nil {
			view.Preview = &preview
		}
	case "restore":
		var report syncing.Report
		report, err = u.service.Restore(name, view.Destination, r.PostForm.Get("approval"))
		if !report.Finished.IsZero() {
			view.Result = &report
		}
	default:
		http.Error(w, "Unknown restore action.", http.StatusBadRequest)
		return
	}
	message := ""
	if errors.Is(err, os.ErrNotExist) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		status, message = http.StatusConflict, err.Error()
		if view.Result != nil && (view.Result.AddedItems+view.Result.AddedFolders+view.Result.AddedAttachments > 0) {
			message += " Some changes were applied. Review the destination before retrying."
		}
	}
	u.render(w, r, status, "restore", pageData{Restore: view, Error: message})
}
