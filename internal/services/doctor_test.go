package services

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"syncwarden/internal/storage"
	"syncwarden/internal/syncing"
	"syncwarden/internal/vault"
)

type diagnosticMemory struct {
	vault.Client
	data    vault.Vault
	version string
	logins  int
}

func (c *diagnosticMemory) Version(context.Context) (string, error)       { return c.version, nil }
func (c *diagnosticMemory) Login(context.Context) error                   { c.logins++; return nil }
func (c *diagnosticMemory) Snapshot(context.Context) (vault.Vault, error) { return c.data, nil }
func (c *diagnosticMemory) Close()                                        {}

type probeFunc func(context.Context) (int64, error)

func (p probeFunc) Revision(ctx context.Context) (int64, error) { return p(ctx) }

func TestDoctorChecksBothAccountsAndAggregatesInventoryProblems(t *testing.T) {
	source := &diagnosticMemory{version: "1.22.1", data: vault.Vault{Folders: []vault.Folder{}, Items: []vault.Object{
		{"id": "first-problem", "name": "bank account", "type": 6},
		{"id": "second-problem", "name": "Other", "type": 99},
	}}}
	dest := &diagnosticMemory{version: "2025.12.0", data: vault.Vault{Folders: []vault.Folder{}, Items: []vault.Object{}}}
	clients := map[string]*diagnosticMemory{"source": source, "dest": dest}
	d := NewDiagnoser(storage.Config{Endpoints: []storage.Endpoint{
		{Name: "Source", Account: storage.Account{ClientID: "source"}},
		{Name: "Destination", Account: storage.Account{ClientID: "dest"}},
	}})
	d.Lookup = func(string) (string, error) { return "/fixture/bw", nil }
	profiles := []string{}
	d.Client = func(a storage.Account, path string, _ storage.Sync) DiagnosticClient {
		profiles = append(profiles, path)
		return clients[a.ClientID]
	}
	d.Probe = func(a storage.Account) (syncing.Probe, error) {
		return probeFunc(func(context.Context) (int64, error) {
			if a.ClientID == "source" {
				return 0, errors.New("TLS test failure")
			}
			return 1, nil
		}), nil
	}
	report := d.Check(context.Background())
	if report.Status != "error" || len(report.Checks) != 10 {
		t.Fatalf("incomplete doctor: %+v", report)
	}
	var details strings.Builder
	for _, c := range report.Checks {
		details.WriteString(c.Detail)
	}
	for _, want := range []string{"predates SSH", "second-problem", "bank account", "TLS test failure"} {
		if !strings.Contains(details.String(), want) {
			t.Fatalf("missing %q: %+v", want, report)
		}
	}
	if source.logins != 1 || dest.logins != 1 {
		t.Fatal("doctor skipped an account")
	}
	for _, profile := range profiles {
		if _, err := os.Stat(profile); !os.IsNotExist(err) {
			t.Fatal("doctor profile not cleaned")
		}
	}
}
