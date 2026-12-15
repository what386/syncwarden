package storage

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const sample = `{
  "endpoints": [{
    "server": "https://vault.bitwarden.com",
    "client_id": "user.source",
    "client_secret": "source-api-secret",
    "password": "source-password"
  },
  {
    "server": "https://vaultwarden.example.com",
    "client_id": "user.dest",
    "client_secret": "destination-api-secret",
    "password": "destination-password"
  }],
  "backup": {"password": "archive-password"}
}`

func sampleWith(t *testing.T, section string, edits map[string]any) string {
	t.Helper()
	var data map[string]any
	if err := json.Unmarshal([]byte(sample), &data); err != nil {
		t.Fatal(err)
	}
	var table map[string]any
	switch section {
	case "source":
		table = data["endpoints"].([]any)[0].(map[string]any)
	case "destination":
		table = data["endpoints"].([]any)[1].(map[string]any)
	default:
		table, _ = data[section].(map[string]any)
		if table == nil {
			table = make(map[string]any)
			data[section] = table
		}
	}
	for key, value := range edits {
		if value == nil {
			delete(table, key)
		} else {
			table[key] = value
		}
	}
	encoded, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

func file(t *testing.T, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "settings.json")
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestDefaultDataDirectoriesAndExplicitPaths(t *testing.T) {
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	backupDir := filepath.Join(root, "backups")
	path := filepath.Join(root, "config", "settings.json")
	t.Setenv("SYNCWARDEN_DEFAULT_STATE_DIR", "")
	t.Setenv("SYNCWARDEN_DEFAULT_BACKUP_DIR", "")
	loaded, err := LoadBytes(path, []byte(sample))
	if err != nil || loaded.Sync.StateDir != stateDir || loaded.Backup.Directory != backupDir {
		t.Fatalf("local defaults did not match the Compose layout: %q and %q, %v", loaded.Sync.StateDir, loaded.Backup.Directory, err)
	}

	stateDir, backupDir = "/data/state", "/data/backups"
	t.Setenv("SYNCWARDEN_DEFAULT_STATE_DIR", stateDir)
	t.Setenv("SYNCWARDEN_DEFAULT_BACKUP_DIR", backupDir)

	loaded, err = LoadBytes(path, []byte(sample))
	if err != nil || loaded.Sync.StateDir != stateDir || loaded.Backup.Directory != backupDir {
		t.Fatalf("container defaults did not apply: %+v, %v", loaded.Sync, err)
	}

	configured := sampleWith(t, "backup", map[string]any{"directory": "archives"})
	configured = strings.Replace(configured, `"endpoints":`, `"sync":{"state_dir":"runtime"},"endpoints":`, 1)
	loaded, err = LoadBytes(path, []byte(configured))
	if err != nil || loaded.Sync.StateDir != filepath.Join(filepath.Dir(path), "runtime") ||
		loaded.Backup.Directory != filepath.Join(filepath.Dir(path), "archives") {
		t.Fatalf("explicit paths did not take precedence: %+v, %v", loaded.Sync, err)
	}
}
func TestDefaultsAndSecrets(t *testing.T) {
	path := file(t, sample)
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Endpoints[0].Server != "https://vault.bitwarden.com" || c.Endpoints[1].Server != "https://vaultwarden.example.com" || c.Sync.PollEvery != time.Minute || c.Backup.Cadence() != "daily" {
		t.Fatalf("unexpected default settings")
	}
	if c.Backup.Directory != filepath.Join(filepath.Dir(path), "backups") {
		t.Fatal("paths are not config-relative")
	}
	data, _ := json.Marshal(c)
	for _, secret := range []string{"source-api-secret", "source-password", "destination-password", "archive-password"} {
		if strings.Contains(string(data), secret) {
			t.Fatal("credential in serialized settings")
		}
	}
}
func TestFlatRetentionAndPolling(t *testing.T) {
	for _, tc := range []struct {
		backup  map[string]any
		cadence string
	}{
		{map[string]any{"retention_daily": 0}, "weekly"},
		{map[string]any{"retention_daily": 0, "retention_weekly": 0}, "monthly"},
		{map[string]any{"retention_daily": 7, "retention_weekly_max_age_days": 60}, "daily"},
	} {
		t.Run(tc.cadence, func(t *testing.T) {
			text := strings.Replace(sampleWith(t, "backup", tc.backup), `{"backup":`, `{"sync":{"poll_every":"30s"},"backup":`, 1)
			c, err := Load(file(t, text))
			if err != nil {
				t.Fatal(err)
			}
			if c.Backup.Cadence() != tc.cadence || c.Sync.PollEvery != 30*time.Second {
				t.Fatal("wrong policy")
			}
		})
	}
}

func TestStrictValidation(t *testing.T) {
	cases := []struct {
		section, key string
		value        any
	}{
		{"backup", "backup_every", "daily"},
		{"backup", "retention", []any{}},
		{"backup", "retention_daily", -1},
		{"backup", "retention_weekly", true},
		{"backup", "retention_daily_max_age_days", 0},
		{"backup", "retention_monthly", "1"},
		{"sync", "run_every", "12h"},
		{"sync", "poll_every", "0s"},
		{"sync", "poll_every", "1.5h"},
		{"sync", "cli_timeout", 0},
		{"sync", "login_attempts", 0},
		{"sync", "import_limit", 0},
		{"sync", "retry_delay", -1},
		{"sync", "run_on_start", true},
		{"unknown", "value", 1},
	}
	for _, tc := range cases {
		t.Run(tc.section+"."+tc.key, func(t *testing.T) {
			text := sampleWith(t, tc.section, map[string]any{tc.key: tc.value})
			if _, err := Load(file(t, text)); err == nil {
				t.Fatal("invalid settings accepted")
			}
		})
	}
	if _, err := Load(file(t, sample+"{}")); err == nil {
		t.Fatal("trailing settings object accepted")
	}
}

func TestAllZeroRetentionDisablesBackupsWithoutPassword(t *testing.T) {
	for _, password := range []any{nil, map[string]string{"env": "UNSET_SYNCWARDEN_BACKUP_PASSWORD"}} {
		text := sampleWith(t, "backup", map[string]any{
			"password": password, "retention_daily": 0, "retention_weekly": 0, "retention_monthly": 0,
		})
		c, err := Load(file(t, text))
		if err != nil {
			t.Fatal(err)
		}
		if c.Backup.Enabled() || c.Backup.Cadence() != "" || c.Backup.Password != "" {
			t.Fatal("backups still enabled")
		}
	}
	text := sampleWith(t, "backup", map[string]any{"password": nil})
	if _, err := Load(file(t, text)); err == nil {
		t.Fatal("enabled backups require a password")
	}
}

func TestSecretReferencesAndNoInterpolation(t *testing.T) {
	t.Setenv("SOURCE_TEST_PASSWORD", "value from environment")
	path := file(t, sampleWith(t, "source", map[string]any{"password": map[string]string{"env": "SOURCE_TEST_PASSWORD"}}))
	c, err := Load(path)
	if err != nil || c.Endpoints[0].Password != "value from environment" {
		t.Fatalf("env reference failed: %v", err)
	}
	secretFile := filepath.Join(filepath.Dir(path), "password")
	os.WriteFile(secretFile, []byte("  spaces  \r\n"), 0600)
	os.WriteFile(path, []byte(sampleWith(t, "source", map[string]any{"password": map[string]string{"file": "password"}})), 0600)
	c, err = Load(path)
	if err != nil || c.Endpoints[0].Password != "  spaces  " {
		t.Fatalf("file reference failed: %v", err)
	}
	os.WriteFile(path, []byte(strings.Replace(sample, "source-password", "${LITERAL}", 1)), 0600)
	c, err = Load(path)
	if err != nil || c.Endpoints[0].Password != "${LITERAL}" {
		t.Fatal("unexpected interpolation")
	}
}
func TestInvalidSecretsAndURLs(t *testing.T) {
	for _, replacement := range []any{
		map[string]string{"env": "UNSET_SYNCWARDEN_TEST"},
		map[string]string{"file": "/does-not-exist"},
		map[string]string{"enc_file": "secret", "keyfile": "key"},
		map[string]string{"env": "A", "file": "B"},
		42, "",
	} {
		if _, err := Load(file(t, sampleWith(t, "source", map[string]any{"password": replacement}))); err == nil {
			t.Fatal("invalid secret accepted")
		}
	}
	for _, url := range []string{"ftp://host", "host", "https://user:secret@host", "https://host?token=secret", ""} {
		if _, err := ServerURL(url); err == nil {
			t.Fatal("invalid server URL accepted")
		}
	}
}
func TestRecoveryOnlyNeedsPasswordAndSanitizedErrors(t *testing.T) {
	if pw, err := RecoveryPassword(file(t, `{"backup":{"password":"test"}}`)); err != nil || pw != "test" {
		t.Fatal(err)
	}
	_, err := Load(file(t, `{"backup":{"password":"sensitive-body"`))
	if err == nil || strings.Contains(err.Error(), "sensitive-body") {
		t.Fatal("unsafe parser error")
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("missing config accepted")
	}
}
func TestDurations(t *testing.T) {
	for value, want := range map[string]time.Duration{"10s": 10 * time.Second, "30m": 30 * time.Minute, "2H": 2 * time.Hour, "1d": 24 * time.Hour} {
		got, err := Duration(value)
		if err != nil || got != want {
			t.Fatal("duration parsing failed")
		}
	}
}

func TestAccountCACertificate(t *testing.T) {
	path := file(t, sampleWith(t, "destination", map[string]any{"ca_cert": "certs/root.crt"}))
	certPath := filepath.Join(filepath.Dir(path), "certs", "root.crt")
	if err := os.MkdirAll(filepath.Dir(certPath), 0700); err != nil {
		t.Fatal(err)
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Endpoints[1].CACert != certPath || c.Endpoints[0].CACert != "" {
		t.Fatal("CA certificate not account-scoped or config-relative")
	}
	for _, content := range []string{"", "not a certificate"} {
		if err := os.WriteFile(certPath, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "Endpoint 2.ca_cert") {
			t.Fatalf("invalid certificate accepted: %v", err)
		}
	}
	if err := os.Remove(certPath); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), certPath) {
		t.Fatalf("missing certificate not diagnosed: %v", err)
	}
	for _, value := range []any{"", 123} {
		text := sampleWith(t, "destination", map[string]any{"ca_cert": value})
		if _, err := Load(file(t, text)); err == nil {
			t.Fatal("invalid ca_cert accepted")
		}
	}
}
