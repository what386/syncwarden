//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"syncwarden/internal/storage"
	"syncwarden/internal/vault"
)

const vaultwardenImage = "vaultwarden/server:1.37.5"

// An environment owns every endpoint. No external vault URL or user config is accepted.
type environment struct {
	t                        *testing.T
	root, engine, bw, binary string
	http                     *http.Client
	roots                    *x509.CertPool
	image, cliVersion        string
}

func newEnvironment(t *testing.T) *environment {
	t.Helper()
	e := &environment{t: t, root: t.TempDir(), http: &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	e.roots = x509.NewCertPool()
	e.http.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: e.roots, MinVersion: tls.VersionTLS12}}
	e.image = os.Getenv("SYNCWARDEN_TEST_IMAGE")
	if e.image == "" {
		e.image = vaultwardenImage
	}
	e.engine = os.Getenv("SYNCWARDEN_TEST_ENGINE")
	if e.engine == "" {
		for _, name := range []string{"docker", "podman"} {
			if path, err := exec.LookPath(name); err == nil {
				e.engine = path
				break
			}
		}
	}
	if e.engine == "" {
		t.Fatal("e2e requires Docker or Podman; set SYNCWARDEN_TEST_ENGINE to its executable")
	}
	e.run(30*time.Second, nil, e.engine, "info")
	var err error
	e.bw, err = exec.LookPath("bw")
	if err != nil {
		t.Fatal("e2e requires the Bitwarden CLI (bw) on PATH")
	}
	version := e.run(30*time.Second, nil, "env", "BITWARDENCLI_APPDATA_DIR="+filepath.Join(e.root, "version-profile"), e.bw, "--version")
	for _, line := range strings.Split(string(version), "\n") {
		if e.cliVersion = vault.ParseCLIVersion(strings.TrimSpace(line)); e.cliVersion != "" {
			break
		}
	}
	if e.cliVersion == "" {
		t.Fatalf("could not read Bitwarden CLI version: %s", version)
	}
	e.t.Logf("Bitwarden CLI %s, image %s", e.cliVersion, e.image)
	e.binary = filepath.Join(e.root, "syncwarden")
	e.run(2*time.Minute, nil, "go", "build", "-o", e.binary, "../../cmd/syncwarden")
	return e
}

func (e *environment) run(timeout time.Duration, input []byte, executable string, args ...string) []byte {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, executable, args...)
	cmd.Stdin = bytes.NewReader(input)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		e.t.Fatalf("%s %v failed: %v\n%s\n%s", filepath.Base(executable), args, err, stderr.Bytes(), out)
	}
	return out
}

func (e *environment) scenario(name string, test func(*testing.T)) {
	parent := e.t
	parent.Helper()
	if !parent.Run(name, func(t *testing.T) {
		e.t = t
		defer func() { e.t = parent }()
		test(t)
	}) {
		parent.FailNow()
	}
}

func randomID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func (e *environment) container(role string) (string, string) {
	e.t.Helper()
	name := "syncwarden-e2e-" + role + "-" + randomID()
	// No host mounts, production configuration, or persistent volumes.
	// Register cleanup before starting: even a timed-out launch can leave a container.
	e.t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if e.t.Failed() {
			out, _ := exec.CommandContext(ctx, e.engine, "logs", "--tail", "80", name).CombinedOutput()
			e.t.Logf("%s logs:\n%s", role, out)
		}
		out, err := exec.CommandContext(ctx, e.engine, "rm", "--force", "--volumes", name).CombinedOutput()
		if err != nil {
			e.t.Errorf("cleanup of owned container %s failed: %v\n%s", name, err, out)
		}
	})
	e.run(3*time.Minute, nil, e.engine, "run", "--detach", "--name", name, "--label", "syncwarden.test="+name,
		"--publish", "127.0.0.1::80", "--env", "SIGNUPS_ALLOWED=true", "--env", "SIGNUPS_VERIFY=false",
		"--env", "I_REALLY_WANT_VOLATILE_STORAGE=true",
		"--env", "ROCKET_PORT=80", "--env", "LOGIN_RATELIMIT_MAX_BURST=1000", e.image)
	port := strings.TrimSpace(string(e.run(15*time.Second, nil, e.engine, "port", name, "80/tcp")))
	if !strings.HasPrefix(port, "127.0.0.1:") || strings.ContainsAny(port, "\r\n") {
		e.t.Fatalf("unexpected container binding %q", port)
	}
	endpoint := "http://" + port
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		response, err := e.http.Get(endpoint + "/alive")
		if err == nil {
			response.Body.Close()
			if response.StatusCode == 200 {
				return e.tlsEndpoint(role, endpoint)
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	e.t.Fatalf("%s Vaultwarden did not become ready", role)
	return "", ""
}

func (e *environment) tlsEndpoint(role, endpoint string) (string, string) {
	e.t.Helper()
	upstream, err := url.Parse(endpoint)
	if err != nil {
		e.t.Fatal(err)
	}
	// Current Bitwarden CLIs require HTTPS. Keep Vaultwarden and the TLS
	// listener on loopback, with a certificate trusted only by the fixtures.
	proxy := httptest.NewTLSServer(&httputil.ReverseProxy{Rewrite: func(req *httputil.ProxyRequest) {
		req.SetURL(upstream)
		req.Out.Host = req.In.Host
		req.SetXForwarded()
	}})
	e.t.Cleanup(proxy.Close)
	cert := proxy.Certificate()
	e.roots.AddCert(cert)
	path := filepath.Join(e.root, role+"-ca.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0600); err != nil {
		e.t.Fatal(err)
	}
	return proxy.URL, path
}

func (e *environment) request(method, address, token, contentType string, body []byte) vault.Object {
	e.t.Helper()
	data := e.requestBody(method, address, token, contentType, body)
	if len(data) == 0 {
		return nil
	}
	var result vault.Object
	if err := json.Unmarshal(data, &result); err != nil {
		e.t.Fatalf("decode fixture API %s %s: %v", method, address, err)
	}
	return result
}

func (e *environment) requestBody(method, address, token, contentType string, body []byte) []byte {
	e.t.Helper()
	req, err := http.NewRequest(method, address, bytes.NewReader(body))
	if err != nil {
		e.t.Fatal(err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Bitwarden-Client-Version", e.cliVersion)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := e.http.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		e.t.Fatal(err)
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		e.t.Fatalf("fixture API %s %s: HTTP %d: %s", method, address, res.StatusCode, data)
	}
	return data
}

type account struct {
	e        *environment
	settings storage.Account
	dir      string
	cli      *vault.CLI
	session  string
}

func (a *account) fixtureCommand(input []byte, args ...string) []byte {
	a.e.t.Helper()
	// Only the isolated profile created for this owned container is ever used.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, a.settings.CLI, args...)
	for _, v := range os.Environ() {
		if !strings.HasPrefix(v, "BW_") && !strings.HasPrefix(v, "BITWARDENCLI_") && !strings.HasPrefix(v, "NODE_EXTRA_CA_CERTS=") {
			cmd.Env = append(cmd.Env, v)
		}
	}
	cmd.Env = append(cmd.Env, "BITWARDENCLI_APPDATA_DIR="+a.dir, "BW_NOINTERACTION=true",
		"BW_SESSION="+a.session, "BW_PASSWORD="+a.settings.Password, "NODE_EXTRA_CA_CERTS="+a.settings.CACert)
	cmd.Stdin = bytes.NewReader(input)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		a.e.t.Fatalf("fixture bw %v: %v\n%s\n%s", args, err, stderr.Bytes(), out)
	}
	return out
}

func (a *account) snapshot() vault.Vault {
	a.e.t.Helper()
	a.fixtureCommand(nil, "sync")
	v, err := a.cli.Snapshot(context.Background())
	if err != nil {
		a.e.t.Fatal(err)
	}
	return v
}

func (e *environment) config(accounts ...*account) string {
	e.t.Helper()
	path := filepath.Join(e.root, "settings.json")
	endpoints := make([]map[string]string, 0, len(accounts))
	for _, account := range accounts {
		a := account.settings
		endpoints = append(endpoints, map[string]string{
			"server": a.Server, "client_id": a.ClientID, "client_secret": a.ClientSecret,
			"password": a.Password, "cli": a.CLI, "ca_cert": a.CACert,
		})
	}
	data, err := json.Marshal(map[string]any{
		"endpoints": endpoints,
		"backup":    map[string]any{"password": "disposable-test-backup-password"},
		"sync":      map[string]any{"poll_every": "1s", "retry_delay": 1},
	})
	if err != nil {
		e.t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		e.t.Fatal(err)
	}
	return path
}
