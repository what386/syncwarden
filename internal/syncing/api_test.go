package syncing

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"syncwarden/internal/storage"
)

func TestAPIURLDerivation(t *testing.T) {
	for _, tc := range []struct{ server, api, identity string }{{"https://vault.bitwarden.com", "https://api.bitwarden.com", "https://identity.bitwarden.com"}, {"https://vault.bitwarden.eu", "https://api.bitwarden.eu", "https://identity.bitwarden.eu"}, {"https://example.com/base/", "https://example.com/base/api", "https://example.com/base/identity"}} {
		a, i, err := ServerURLs(tc.server)
		if err != nil || a != tc.api || i != tc.identity {
			t.Fatal("incorrect endpoints")
		}
	}
}

type diagnosticTransport func(*http.Request) (*http.Response, error)

func (f diagnosticTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestAPITransportErrorRetainsEndpointAndCause(t *testing.T) {
	api, err := NewAPI(storage.Account{Server: "https://vault.invalid", ClientSecret: "DO-NOT-LOG"}, "fixture", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	cause := errors.New("certificate signed by unknown authority")
	api.Client.Transport = diagnosticTransport(func(*http.Request) (*http.Response, error) { return nil, cause })
	_, err = api.Revision(context.Background())
	if !errors.Is(err, cause) {
		t.Fatalf("underlying error lost: %v", err)
	}
	for _, want := range []string{"POST", "https://vault.invalid/identity/connect/token", "certificate signed by unknown authority"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("missing %q: %v", want, err)
		}
	}
	if strings.Contains(err.Error(), "DO-NOT-LOG") {
		t.Fatal("request credentials included in error")
	}
}

func TestCustomCAIsAccountScopedAndVerifiesHostname(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/identity/connect/token" {
			fmt.Fprint(w, `{"access_token":"fixture","expires_in":3600}`)
			return
		}
		fmt.Fprint(w, "42")
	}))
	defer server.Close()
	certPath := filepath.Join(t.TempDir(), "root.crt")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	a := storage.Account{Server: server.URL, CACert: certPath}
	trusted, err := NewAPI(a, "fixture", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if rev, err := trusted.Revision(context.Background()); err != nil || rev != 42 {
		t.Fatalf("custom CA not trusted: %d %v", rev, err)
	}
	a.CACert = ""
	other, err := NewAPI(a, "fixture", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Revision(context.Background()); err == nil {
		t.Fatal("destination CA leaked into another account")
	}
	a.CACert = certPath
	wrongHost, err := NewAPI(a, "fixture", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	transport := wrongHost.Client.Transport.(*http.Transport)
	if transport.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("certificate verification disabled")
	}
	transport.TLSClientConfig.ServerName = "wrong-host.invalid"
	if _, err := wrongHost.Revision(context.Background()); err == nil {
		t.Fatal("hostname mismatch accepted")
	}
	if _, err := NewAPI(storage.Account{Server: server.URL, CACert: filepath.Join(t.TempDir(), "missing.crt")}, "fixture", time.Second); err == nil {
		t.Fatal("missing CA file accepted")
	}
}
func TestAPITokensCachedRefreshedAnd401Retried(t *testing.T) {
	tokens, reads := 0, 0
	force401 := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/identity/connect/token":
			tokens++
			r.ParseForm()
			if r.Form.Get("client_secret") != "api-secret" || r.Form.Get("deviceIdentifier") != "device" || r.Form.Get("grant_type") != "client_credentials" {
				t.Error("invalid auth request")
			}
			if strings.Contains(r.Form.Encode(), "master-password") {
				t.Error("master password sent to API")
			}
			fmt.Fprintf(w, `{"access_token":"token-%d","expires_in":3600}`, tokens)
		case "/api/accounts/revision-date":
			reads++
			if force401 {
				force401 = false
				w.WriteHeader(401)
				return
			}
			if r.Header.Get("Authorization") != fmt.Sprintf("Bearer token-%d", tokens) {
				t.Error("wrong cached token")
			}
			fmt.Fprint(w, "1700000000123")
		default:
			t.Error("unexpected endpoint")
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	api, err := NewAPI(storage.Account{Server: server.URL, ClientID: "user.id", ClientSecret: "api-secret", Password: "master-password"}, "device", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Now()
	api.Now = func() time.Time { return clock }
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		if rev, err := api.Revision(ctx); err != nil || rev != 1700000000123 {
			t.Fatal(err)
		}
	}
	if tokens != 1 {
		t.Fatal("token not cached")
	}
	clock = clock.Add(time.Hour)
	if _, err := api.Revision(ctx); err != nil {
		t.Fatal(err)
	}
	if tokens != 2 {
		t.Fatal("token not refreshed")
	}
	force401 = true
	if _, err := api.Revision(ctx); err != nil {
		t.Fatal(err)
	}
	if tokens != 3 || reads != 5 || !api.recoveredRevision {
		t.Fatalf("wrong retry behavior: tokens %d reads %d", tokens, reads)
	}
	if _, err := api.Revision(ctx); err != nil || api.recoveredRevision {
		t.Fatalf("recovery should apply only to the retried revision request: %v", err)
	}
}
func TestAPIRevisionValidationAndSanitizedRateLimit(t *testing.T) {
	body := "null"
	status := 200
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "connect/token") {
			fmt.Fprint(w, `{"access_token":"token"}`)
			return
		}
		if status != 200 {
			w.Header().Set("Retry-After", "120")
			w.WriteHeader(status)
		}
		fmt.Fprint(w, body)
	}))
	defer server.Close()
	api, _ := NewAPI(storage.Account{Server: server.URL}, "device", time.Second)
	for _, value := range []string{"null", "true", "-1", `"123"`, "123.5", "{}", "not-json"} {
		body = value
		if _, err := api.Revision(context.Background()); err == nil {
			t.Fatal("invalid revision accepted", value)
		}
	}
	status = 429
	body = "secret response body"
	_, err := api.Revision(context.Background())
	failure, ok := err.(*APIError)
	if !ok || failure.RetryAfter != 120*time.Second || strings.Contains(err.Error(), "secret") {
		t.Fatal("unsafe rate-limit handling", err)
	}
}
func TestAPIRedirectsDoNotForwardCredentials(t *testing.T) {
	received := false
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { received = true }))
	defer target.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.URL, 307) }))
	defer source.Close()
	api, _ := NewAPI(storage.Account{Server: source.URL, ClientSecret: "secret"}, "device", time.Second)
	if _, err := api.Revision(context.Background()); err == nil {
		t.Fatal("redirect accepted")
	}
	if received {
		t.Fatal("credentials followed a redirect")
	}
}
