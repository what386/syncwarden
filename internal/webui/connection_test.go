package webui

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEndpointConnectionUsesDraftWithoutSaving(t *testing.T) {
	vaultAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Bitwarden-Client-Version") != "2026.8.0" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"version_header_missing"}`)
			return
		}
		switch r.URL.Path {
		case "/identity/connect/token":
			if r.FormValue("client_id") != "draft-id" || r.FormValue("client_secret") != "saved-secret" {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"error":"invalid_client","error_description":"server rejected key saved-secret"}`)
				return
			}
			_, _ = io.WriteString(w, `{"access_token":"fixture","expires_in":300}`)
		case "/api/accounts/revision-date":
			_, _ = io.WriteString(w, "1")
		default:
			http.NotFound(w, r)
		}
	}))
	defer vaultAPI.Close()

	u := testUI(t)
	bw := filepath.Join(filepath.Dir(u.file), "bw-fixture")
	if err := os.WriteFile(bw, []byte(`#!/bin/sh
case "$1" in
  logout|config|sync) exit 0 ;;
  login) printf '%s\n' 'You are logged in!' ;;
  --version) echo 2026.8.0 ;;
  unlock)
    if [ "$BW_PASSWORD" = "draft-password" ]; then
      echo fixture-session
    else
      echo "could not unlock with $BW_PASSWORD" >&2
      exit 1
    fi
    ;;
  *) exit 1 ;;
esac
`), 0700); err != nil {
		t.Fatal(err)
	}
	saved := []byte(`{"endpoints":[{"server":"https://saved.invalid","cli":"./bw-fixture","client_secret":"saved-secret","password":"saved-password"},{"server":"https://untested.invalid"}]}`)
	if err := os.WriteFile(u.file, saved, 0600); err != nil {
		t.Fatal(err)
	}
	form := endpointFormFor(t, u)
	form["endpoint"] = []string{"1"}
	form.Set("endpoint.1.server", vaultAPI.URL)
	form.Set("endpoint.1.client_id", "draft-id")
	form.Set("endpoint.1.password", "draft-password")

	handler := u.handler()
	if res := request(handler, "POST", "/endpoints/test", form, nil, ""); res.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated connection test: %d", res.Code)
	}
	response := request(handler, "POST", "/endpoints/test", form, u.cookie(), "")
	if response.Code != http.StatusOK {
		t.Fatalf("connection test: %d %s", response.Code, response.Body)
	}
	form.Set("endpoint.1.password", "wrong-password")
	response = request(handler, "POST", "/endpoints/test", form, u.cookie(), "")
	var failure connectionResult
	if err := json.Unmarshal(response.Body.Bytes(), &failure); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusUnprocessableEntity || !strings.Contains(failure.Error, "unlock") ||
		strings.Contains(failure.Error, "wrong-password") {
		t.Fatalf("failed unlock: %d %s", response.Code, response.Body)
	}
	form.Set("endpoint.1.password", "draft-password")
	form.Set("endpoint.1.client_id", "wrong-id")
	response = request(handler, "POST", "/endpoints/test", form, u.cookie(), "")
	if err := json.Unmarshal(response.Body.Bytes(), &failure); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusUnprocessableEntity || !strings.Contains(failure.Error, "invalid_client") ||
		!strings.Contains(failure.Error, "server rejected key [redacted]") ||
		strings.Contains(failure.Error, "saved-secret") {
		t.Fatalf("failed API key sign-in: %d %s", response.Code, response.Body)
	}
	if got, err := os.ReadFile(u.file); err != nil || !bytes.Equal(got, saved) {
		t.Fatalf("connection test changed settings: %v", err)
	}
}
