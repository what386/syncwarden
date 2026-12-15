// Package storage manages persistent configuration, settings, and credentials.
package storage

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

type Account struct {
	Server       string
	ClientID     string
	ClientSecret string `json:"-"`
	Password     string `json:"-"`
	CLI          string
	CACert       string
}
type Rule struct {
	Period     string `json:"period"`
	Keep       int    `json:"keep_amount"`
	MaxAgeDays int    `json:"retention_days,omitempty"`
}
type Backup struct {
	Directory string
	Password  string `json:"-"`
	Rules     []Rule
}

func (b Backup) Enabled() bool { return b.Cadence() != "" }

func (b Backup) Cadence() string {
	for _, period := range []string{"daily", "weekly", "monthly"} {
		for _, r := range b.Rules {
			if r.Period == period && r.Keep > 0 {
				return period
			}
		}
	}
	return ""
}

type Sync struct {
	Automatic          bool
	PropagateEdits     bool
	PropagateDeletions bool
	StateDir           string
	CLITimeout         time.Duration
	LoginAttempts      int
	RetryDelay         time.Duration
	ImportLimit        int
	PollEvery          time.Duration
}
type Endpoint struct {
	Name string
	Account
}

type Config struct {
	Endpoints []Endpoint
	Backup    Backup
	Sync      Sync
}

func (s Sync) MetadataDir() string {
	if s.StateDir == "" {
		return ""
	}
	return filepath.Join(s.StateDir, "metadata")
}

func (s Sync) BackupMetadataDir() string {
	if s.StateDir == "" {
		return ""
	}
	return filepath.Join(s.StateDir, "backup")
}

func (s Sync) EndpointDir(role string) string {
	return filepath.Join(s.StateDir, "endpoints", role)
}

type rawAccount struct {
	Server       string  `json:"server"`
	ClientID     any     `json:"client_id"`
	ClientSecret any     `json:"client_secret"`
	Password     any     `json:"password"`
	CLI          string  `json:"cli"`
	CACert       *string `json:"ca_cert"`
}
type rawBackup struct {
	Directory  string `json:"directory"`
	Password   any    `json:"password"`
	Daily      *int   `json:"retention_daily"`
	Weekly     *int   `json:"retention_weekly"`
	Monthly    *int   `json:"retention_monthly"`
	DailyAge   *int   `json:"retention_daily_max_age_days"`
	WeeklyAge  *int   `json:"retention_weekly_max_age_days"`
	MonthlyAge *int   `json:"retention_monthly_max_age_days"`
}
type rawSync struct {
	Automatic          bool   `json:"automatic"`
	PropagateEdits     bool   `json:"propagate_edits"`
	PropagateDeletions bool   `json:"propagate_deletions"`
	StateDir           string `json:"state_dir"`
	CLITimeout         *int   `json:"cli_timeout"`
	Attempts           *int   `json:"login_attempts"`
	Delay              *int   `json:"retry_delay"`
	Limit              *int   `json:"import_limit"`
	PollEvery          string `json:"poll_every"`
}
type rawEndpoint struct {
	Name string `json:"name"`
	rawAccount
}

type rawConfig struct {
	Endpoints []rawEndpoint `json:"endpoints"`
	Backup    rawBackup     `json:"backup"`
	Sync      rawSync       `json:"sync"`
}

func FilePath(path string) (string, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", errors.New("invalid configuration path")
	}
	// Resolve relative paths from the target when the settings file is a symlink.
	if resolved, e := filepath.EvalSymlinks(absolute); e == nil {
		absolute = resolved
	}
	return absolute, nil
}

func decode(r io.Reader) (rawConfig, error) {
	var raw rawConfig
	decoder := json.NewDecoder(r)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&raw); err != nil {
		return raw, errors.New("invalid JSON settings: check syntax, types, and unknown keys")
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return raw, errors.New("invalid JSON settings: expected a single object")
	}
	return raw, nil
}

func read(path string) (rawConfig, string, error) {
	absolute, err := FilePath(path)
	if err != nil {
		return rawConfig{}, "", err
	}
	f, err := os.Open(absolute)
	if err != nil {
		return rawConfig{}, "", errors.New("cannot read settings file")
	}
	defer f.Close()
	raw, err := decode(f)
	return raw, filepath.Dir(absolute), err
}
func ResolveSecret(value any, label, base string, lookup func(string) (string, bool)) (string, error) {
	var result string
	switch v := value.(type) {
	case string:
		result = v
	case map[string]any:
		if len(v) != 1 {
			return "", fmt.Errorf("%s must use one env or file reference", label)
		}
		if key, ok := v["env"].(string); ok && key != "" {
			result, _ = lookup(key)
		} else if name, ok := v["file"].(string); ok && name != "" {
			file, err := Path(base, name)
			if err != nil {
				return "", fmt.Errorf("cannot load %s", label)
			}
			data, err := os.ReadFile(file)
			if err != nil {
				return "", fmt.Errorf("cannot load %s", label)
			}
			result = strings.TrimRight(string(data), "\r\n")
		} else {
			return "", fmt.Errorf("%s must use one env or file reference", label)
		}
	default:
		return "", fmt.Errorf("%s must resolve to a nonempty string", label)
	}
	if result == "" || strings.ContainsRune(result, 0) {
		return "", fmt.Errorf("%s must resolve to a nonempty string", label)
	}
	return result, nil
}
func Path(base, name string) (string, error) {
	if name == "" || strings.ContainsRune(name, 0) {
		return "", errors.New("path must be nonempty")
	}
	if name == "~" || strings.HasPrefix(name, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		if name == "~" {
			name = home
		} else {
			name = filepath.Join(home, strings.TrimPrefix(name, "~/"))
		}
	}
	if !filepath.IsAbs(name) {
		name = filepath.Join(base, name)
	}
	return filepath.Clean(name), nil
}
func ServerURL(server string) (string, error) {
	server = strings.TrimRight(server, "/")
	u, err := url.Parse(server)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("server must be an absolute HTTP(S) URL without credentials or query strings")
	}
	return server, nil
}
func account(raw rawAccount, side, base string) (Account, error) {
	var a Account
	var err error
	if a.Server, err = ServerURL(raw.Server); err != nil {
		return a, fmt.Errorf("%s: %w", side, err)
	}
	if raw.CACert != nil {
		if a.CACert, err = Path(base, *raw.CACert); err != nil {
			return a, fmt.Errorf("%s.ca_cert: %w", side, err)
		}
		if _, err = CertificatePool(a.CACert); err != nil {
			return a, fmt.Errorf("%s.ca_cert: %w", side, err)
		}
	}
	for _, field := range []struct {
		value  any
		name   string
		target *string
	}{{raw.ClientID, "client_id", &a.ClientID}, {raw.ClientSecret, "client_secret", &a.ClientSecret}, {raw.Password, "password", &a.Password}} {
		*field.target, err = ResolveSecret(field.value, side+"."+field.name, base, os.LookupEnv)
		if err != nil {
			return a, err
		}
	}
	a.CLI = raw.CLI
	if a.CLI == "" {
		a.CLI = "bw"
	}
	if strings.ContainsRune(a.CLI, 0) {
		return a, errors.New("invalid CLI path")
	}
	if strings.Contains(a.CLI, "/") {
		a.CLI, err = Path(base, a.CLI)
	}
	return a, err
}

var durationPattern = regexp.MustCompile(`^([1-9][0-9]*)([smhdSMHD])$`)

func Duration(value string) (time.Duration, error) {
	m := durationPattern.FindStringSubmatch(strings.TrimSpace(value))
	if m == nil {
		return 0, errors.New("poll_every must be a positive duration such as 30s or 1m")
	}
	n, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil {
		return 0, errors.New("poll_every is too large")
	}
	factor := map[string]int64{"s": 1, "m": 60, "h": 3600, "d": 86400}[strings.ToLower(m[2])]
	if n > int64((1<<63-1)/int64(time.Second))/factor {
		return 0, errors.New("poll_every is too large")
	}
	return time.Duration(n*factor) * time.Second, nil
}
func number(value *int, fallback, minimum int, label string) (int, error) {
	if value == nil {
		return fallback, nil
	}
	if *value < minimum {
		return 0, fmt.Errorf("%s must be at least %d", label, minimum)
	}
	return *value, nil
}
func dataDirectory(base, configured, environment, name string) (string, error) {
	if path := cmp.Or(configured, os.Getenv(environment)); path != "" {
		return Path(base, path)
	}
	if filepath.Base(base) == "config" {
		base = filepath.Dir(base)
	}
	return Path(base, name)
}

func backup(raw rawBackup, base string) (Backup, error) {
	var b Backup
	var err error
	b.Directory, err = dataDirectory(base, raw.Directory, "SYNCWARDEN_DEFAULT_BACKUP_DIR", "backups")
	if err != nil {
		return b, err
	}
	for _, tier := range []struct {
		p         string
		keep, age *int
		fallback  int
	}{{"daily", raw.Daily, raw.DailyAge, 7}, {"weekly", raw.Weekly, raw.WeeklyAge, 4}, {"monthly", raw.Monthly, raw.MonthlyAge, 1}} {
		keep, e := number(tier.keep, tier.fallback, 0, "retention_"+tier.p)
		if e != nil {
			return b, e
		}
		age, e := number(tier.age, 0, 1, "retention_"+tier.p+"_max_age_days")
		if e != nil {
			return b, e
		}
		if keep > 0 {
			b.Rules = append(b.Rules, Rule{tier.p, keep, age})
		}
	}
	if b.Enabled() {
		if raw.Password == nil {
			return b, errBackupPasswordRequired
		}
		b.Password, err = ResolveSecret(raw.Password, "backup.password", base, os.LookupEnv)
		if err != nil {
			return b, err
		}
	}
	return b, nil
}
func Load(path string) (Config, error) {
	raw, base, err := read(path)
	if err != nil {
		return Config{}, err
	}
	return resolve(raw, base)
}

// LoadBytes validates an unpublished configuration using its intended file location.
func LoadBytes(path string, data []byte) (Config, error) {
	absolute, err := FilePath(path)
	if err != nil {
		return Config{}, err
	}
	raw, err := decode(bytes.NewReader(data))
	if err != nil {
		return Config{}, err
	}
	return resolve(raw, filepath.Dir(absolute))
}

func resolve(raw rawConfig, base string) (Config, error) {
	var c Config
	if err := resolveEndpoints(&c, raw, base); err != nil {
		return c, err
	}
	return resolveApp(c, raw, base)
}

var errEndpointsRequired = errors.New("Configure at least two endpoints on the Endpoints page.")
var errBackupPasswordRequired = errors.New("Set a backup password or disable backups in Settings.")

func resolveEndpoints(c *Config, raw rawConfig, base string) error {
	if len(raw.Endpoints) < 2 {
		return errEndpointsRequired
	}
	seen := make(map[[2]string]bool)
	for i, endpoint := range raw.Endpoints {
		name := strings.TrimSpace(endpoint.Name)
		if name == "" {
			name = fmt.Sprintf("Endpoint %d", i+1)
		}
		if utf8.RuneCountInString(name) > 120 || strings.ContainsAny(name, "\r\n\x00") {
			return fmt.Errorf("Endpoint %d has an invalid display name", i+1)
		}
		a, err := account(endpoint.rawAccount, name, base)
		if err != nil {
			return err
		}
		key := [2]string{strings.ToLower(a.Server), a.ClientID}
		if seen[key] {
			return fmt.Errorf("%s uses an account already configured on another endpoint", name)
		}
		seen[key] = true
		c.Endpoints = append(c.Endpoints, Endpoint{name, a})
	}
	return nil
}

func resolveApp(c Config, raw rawConfig, base string) (Config, error) {
	var err error
	c.Sync.Automatic = raw.Sync.Automatic
	c.Sync.PropagateEdits = raw.Sync.PropagateEdits
	c.Sync.PropagateDeletions = raw.Sync.PropagateDeletions
	var backupErr error
	c.Backup, backupErr = backup(raw.Backup, base)
	if c.Sync.StateDir, err = dataDirectory(base, raw.Sync.StateDir, "SYNCWARDEN_DEFAULT_STATE_DIR", "state"); err != nil {
		return c, err
	}
	timeout, e := number(raw.Sync.CLITimeout, 120, 1, "cli_timeout")
	if e != nil || timeout > 86400 {
		return c, errors.New("cli_timeout must be between 1 and 86400 seconds")
	}
	c.Sync.CLITimeout = time.Duration(timeout) * time.Second
	if c.Sync.LoginAttempts, err = number(raw.Sync.Attempts, 3, 1, "login_attempts"); err != nil {
		return c, err
	}
	delay, e := number(raw.Sync.Delay, 5, 0, "retry_delay")
	if e != nil || delay > 86400 {
		return c, errors.New("retry_delay must be between 0 and 86400 seconds")
	}
	c.Sync.RetryDelay = time.Duration(delay) * time.Second
	if c.Sync.ImportLimit, err = number(raw.Sync.Limit, 0, 1, "import_limit"); err != nil {
		return c, err
	}
	interval := raw.Sync.PollEvery
	if interval == "" {
		interval = "60s"
	}
	if c.Sync.PollEvery, err = Duration(interval); err != nil {
		return c, err
	}
	return c, backupErr
}

// Recovery needs only the backup password; account credentials are not required.
func RecoveryPassword(path string) (string, error) {
	raw, base, err := read(path)
	if err != nil {
		return "", err
	}
	return ResolveSecret(raw.Backup.Password, "backup.password", base, os.LookupEnv)
}
