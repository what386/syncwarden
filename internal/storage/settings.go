package storage

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

type field struct {
	Key, Label, Type, Default, Hint string
}
type section struct {
	Key, Title string
	Fields     []field
}
type input struct {
	field
	Name, Value string
	Saved       bool
	Options     []CertificateOption
}
type formSection struct {
	Title     string
	Inputs    []input
	Retention []retentionRow
}
type retentionRow struct {
	Period     string
	Count, Age input
}
type SettingsPage struct {
	Revision                                             string
	Sections                                             []formSection
	Automatic, PropagateEdits, PropagateDeletions, Saved bool
	Certificates                                         []ManagedCertificate
}

var endpointFields = []field{
	{"server", "Server URL", "url", "", ""},
	{"client_id", "Personal API client ID", "password", "", ""},
	{"client_secret", "Personal API client secret", "password", "", ""},
	{"password", "Vault master password", "password", "", ""},
	{"ca_cert", "Custom CA certificate", "certificate", "", ""},
}

var sections = []section{
	{"sync", "Synchronization", []field{
		{"poll_every", "Check interval", "text", "60s", "Use a duration like 60s or 5m."},
	}},
	{"backup", "Encrypted backups", []field{
		{"password", "Backup encryption password", "password", "", "Keep this password for recovery. Entering a new one leaves older archives encrypted with their previous password."},
		{"retention_daily", "Daily snapshots", "number", "7", "Set all three snapshot counts to zero to disable backups."},
		{"retention_weekly", "Weekly snapshots", "number", "4", ""},
		{"retention_monthly", "Monthly snapshots", "number", "1", ""},
		{"retention_daily_max_age_days", "Maximum daily age in days", "number", "", "Optional."},
		{"retention_weekly_max_age_days", "Maximum weekly age in days", "number", "", "Optional."},
		{"retention_monthly_max_age_days", "Maximum monthly age in days", "number", "", "Optional."},
	}},
	{"sync", "Advanced", []field{
		{"import_limit", "Item limit per type and run", "number", "", "Leave blank for unlimited."},
		{"cli_timeout", "CLI timeout in seconds", "number", "120", ""},
		{"login_attempts", "Login attempts", "number", "3", ""},
		{"retry_delay", "Initial login retry delay in seconds", "number", "5", ""},
	}},
}

type SettingsFile struct {
	path             string
	tables           map[string]any
	revision         string
	certs            []CertificateOption
	editingEndpoints bool
}

func OpenSettings(path string) (SettingsFile, error) {
	file := SettingsFile{path: path, tables: make(map[string]any)}
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return file, errors.New("Could not read the configuration file.")
	}
	file.revision = fmt.Sprintf("%x", sha256.Sum256(data))
	if err == nil {
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.UseNumber()
		if !json.Valid(data) || decoder.Decode(&file.tables) != nil || file.tables == nil {
			return file, errors.New("Could not read saved settings. The settings file must contain a JSON object.")
		}
	}
	for _, section := range sections {
		if value, present := file.tables[section.Key]; present {
			if _, ok := value.(map[string]any); !ok {
				return file, errors.New("The configuration file contains an invalid settings table. Correct it on disk before editing settings here.")
			}
		}
	}
	if stored, present := file.tables["endpoints"]; present {
		endpoints, ok := stored.([]any)
		if !ok {
			return file, errors.New("Saved endpoints must be a JSON array.")
		}
		for _, endpoint := range endpoints {
			if _, ok := endpoint.(map[string]any); !ok {
				return file, errors.New("Each saved endpoint must be a JSON object.")
			}
		}
	}
	file.certs, err = listCACertificates(path)
	if err != nil {
		return file, errors.New("Could not read uploaded CA certificates.")
	}
	return file, nil
}

func (file SettingsFile) table(name string) map[string]any {
	table, ok := file.tables[name].(map[string]any)
	if !ok {
		table = make(map[string]any)
		file.tables[name] = table
	}
	return table
}

func (file SettingsFile) Page() SettingsPage {
	page := SettingsPage{Revision: file.revision, Certificates: file.managedCertificates()}
	syncSettings, _ := file.tables["sync"].(map[string]any)
	page.Automatic, _ = syncSettings["automatic"].(bool)
	page.PropagateEdits, _ = syncSettings["propagate_edits"].(bool)
	page.PropagateDeletions, _ = syncSettings["propagate_deletions"].(bool)
	for _, section := range sections {
		group := formSection{Title: section.Title}
		table, _ := file.tables[section.Key].(map[string]any)
		group.Inputs = file.inputs(section.Key, section.Fields, table)
		if section.Key == "backup" {
			byKey := make(map[string]input)
			for _, field := range group.Inputs {
				byKey[field.Key] = field
			}
			for _, period := range []string{"daily", "weekly", "monthly"} {
				group.Retention = append(group.Retention, retentionRow{period, byKey["retention_"+period], byKey["retention_"+period+"_max_age_days"]})
			}
		}
		page.Sections = append(page.Sections, group)
	}
	return page
}

func (file SettingsFile) inputs(prefix string, fields []field, table map[string]any) []input {
	var inputs []input
	for _, spec := range fields {
		value, exists := table[spec.Key]
		item := input{field: spec, Name: prefix + "." + spec.Key, Saved: exists}
		if spec.Type != "password" {
			item.Value = spec.Default
			if exists {
				item.Value = fmt.Sprint(value)
			}
		}
		if spec.Type == "certificate" {
			item.Options = file.certs
			if item.Value != "" && !file.hasCertificate(item.Value) {
				item.Value = keepCurrentCA
				item.Options = append([]CertificateOption{{Name: "Keep current certificate", Value: keepCurrentCA}}, file.certs...)
			}
		}
		inputs = append(inputs, item)
	}
	return inputs
}

const keepCurrentCA = "current"

func (file SettingsFile) hasCertificate(value string) bool {
	return slices.ContainsFunc(file.certs, func(cert CertificateOption) bool { return cert.Value == value })
}

func (file *SettingsFile) SetAutomaticSync(enabled bool) {
	file.table("sync")["automatic"] = enabled
}

func (file *SettingsFile) Edit(values url.Values) (SettingsPage, error) {
	if values.Get("revision") != file.revision {
		return file.Page(), errors.New("Settings changed since you opened this page. Review the current values and try again.")
	}
	original := file.Page()
	draft := func() SettingsPage {
		page := file.Page()
		for i := range page.Sections {
			for j := range page.Sections[i].Inputs {
				item := &page.Sections[i].Inputs[j]
				if item.Type == "password" {
					item.Saved = original.Sections[i].Inputs[j].Saved
				}
			}
		}
		return page
	}
	file.SetAutomaticSync(values.Get("automatic") == "on")
	file.table("sync")["propagate_edits"] = values.Get("propagate_edits") == "on"
	file.table("sync")["propagate_deletions"] = values.Get("propagate_deletions") == "on"
	for _, section := range sections {
		if err := file.editInputs(values, section.Key, section.Title, section.Fields, file.table(section.Key)); err != nil {
			return draft(), err
		}
	}
	return draft(), nil
}

func (file *SettingsFile) editInputs(values url.Values, prefix, label string, fields []field, table map[string]any) error {
	for _, field := range fields {
		value := values.Get(prefix + "." + field.Key)
		if field.Type == "password" {
			if value != "" {
				table[field.Key] = value
			}
			continue
		}
		if field.Type == "certificate" && value != "" {
			current, _ := table[field.Key].(string)
			if value == keepCurrentCA && current != "" {
				continue
			}
			if !file.hasCertificate(value) {
				return fmt.Errorf("Choose an uploaded CA certificate for %s.", label)
			}
		}
		value = strings.TrimSpace(value)
		if value == "" {
			delete(table, field.Key)
		} else if field.Type == "number" {
			number, err := strconv.Atoi(value)
			if err != nil {
				return fmt.Errorf("%s must be a whole number", field.Label)
			}
			table[field.Key] = number
		} else {
			table[field.Key] = value
		}
	}
	return nil
}

type SettingsWriteError struct {
	Err       error
	Published bool
}

func (e *SettingsWriteError) Error() string {
	if e.Published {
		return "Settings took effect, but Syncwarden could not confirm the write was flushed to disk."
	}
	return "Could not write settings to disk. Check the configuration directory permissions."
}

func (e *SettingsWriteError) Unwrap() error { return e.Err }

// Save validates and writes the settings. It also returns the resolved configuration
// if the file was published before a directory flush failed.
func (file *SettingsFile) Save() (*Config, error) {
	data, err := json.MarshalIndent(file.tables, "", "  ")
	if err != nil {
		return nil, errors.New("Could not encode settings.")
	}
	raw, err := decode(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	absolute, err := FilePath(file.path)
	if err != nil {
		return nil, err
	}
	base := filepath.Dir(absolute)
	cfg, appErr := resolveApp(Config{}, raw, base)
	endpointErr := resolveEndpoints(&cfg, raw, base)
	if appErr != nil && !(file.editingEndpoints && errors.Is(appErr, errBackupPasswordRequired)) {
		return nil, appErr
	}
	if endpointErr != nil && !(!file.editingEndpoints && errors.Is(endpointErr, errEndpointsRequired)) {
		return nil, endpointErr
	}
	var ready *Config
	if appErr == nil && endpointErr == nil {
		ready = &cfg
	}
	data = append(data, '\n')
	if err := AtomicWrite(file.path, data); err != nil {
		writeErr := &SettingsWriteError{Err: err}
		// AtomicWrite can report a directory flush failure after the rename.
		if written, readErr := os.ReadFile(file.path); readErr == nil && bytes.Equal(written, data) {
			file.revision = fmt.Sprintf("%x", sha256.Sum256(written))
			writeErr.Published = true
			return ready, writeErr
		}
		return nil, writeErr
	}
	file.revision = fmt.Sprintf("%x", sha256.Sum256(data))
	return ready, nil
}
