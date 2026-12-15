package webui

import (
	"encoding/json"
	"net/http"
)

type connectionResult struct {
	Error string `json:"error,omitempty"`
}

func (u *ui) testEndpointConnection(w http.ResponseWriter, r *http.Request) {
	if !parseForm(w, r, u.session(r).CSRF) {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	respond := func(status int, message string) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(connectionResult{Error: message})
	}
	failure, err := u.service.TestConnection(r.Context(), r.PostForm)
	switch {
	case err != nil:
		respond(http.StatusBadRequest, err.Error())
	case failure != "":
		respond(http.StatusUnprocessableEntity, failure)
	default:
		respond(http.StatusOK, "")
	}
}
