package services

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"syncwarden/internal/storage"
	"syncwarden/internal/syncing"
	"syncwarden/internal/vault"
)

type DiagnosticCheck struct {
	Account string `json:"account"`
	Check   string `json:"check"`
	OK      bool   `json:"ok"`
	Detail  string `json:"detail"`
}
type DoctorReport struct {
	Status string            `json:"status"`
	Checks []DiagnosticCheck `json:"checks"`
}
type DiagnosticClient interface {
	vault.Client
	Version(context.Context) (string, error)
}
type Diagnoser struct {
	Config storage.Config
	Client func(storage.Account, string, storage.Sync) DiagnosticClient
	Probe  func(storage.Account) (syncing.Probe, error)
	Lookup func(string) (string, error)
}

func NewDiagnoser(c storage.Config) *Diagnoser {
	return &Diagnoser{Config: c, Client: func(a storage.Account, dir string, s storage.Sync) DiagnosticClient { return vault.NewCLI(a, dir, s) }, Probe: func(a storage.Account) (syncing.Probe, error) {
		return syncing.NewAPI(a, syncing.DeviceID("syncwarden:doctor:"+a.Server+":"+a.ClientID), 30*time.Second)
	}, Lookup: exec.LookPath}
}

func (d *Diagnoser) Check(ctx context.Context) DoctorReport {
	return d.check(ctx, true)
}

func (d *Diagnoser) CheckConnection(ctx context.Context) DoctorReport {
	return d.check(ctx, false)
}

func (d *Diagnoser) check(ctx context.Context, checkInventory bool) DoctorReport {
	report := DoctorReport{Status: "success", Checks: []DiagnosticCheck{}}
	add := func(side, name, detail string, err error) {
		if err != nil {
			report.Status = "error"
			detail = err.Error()
		}
		report.Checks = append(report.Checks, DiagnosticCheck{side, name, err == nil, detail})
	}
	root, err := d.Config.Sync.MakeTempDir("doctor-")
	if err != nil {
		add("local", "temporary profile", "", err)
		return report
	}
	defer os.RemoveAll(root)
	for i, endpoint := range d.Config.Endpoints {
		a, side := endpoint.Account, endpoint.Name
		executable, err := d.Lookup(a.CLI)
		add(side, "CLI executable", executable, err)
		if err == nil {
			a.CLI = executable
			c := d.Client(a, filepath.Join(root, strconv.Itoa(i)), d.Config.Sync)
			func() {
				defer c.Close()
				if checkInventory {
					version, err := c.Version(ctx)
					add(side, "CLI version", version, validateCLIVersion(version, err))
				}
				err := c.Login(ctx)
				add(side, "CLI login/unlock/sync", a.Server, err)
				if err == nil && checkInventory {
					v, err := c.Snapshot(ctx)
					if err == nil {
						err = vault.Validate(v)
					}
					add(side, "inventory", fmt.Sprintf("%d personal items, %d folders", len(v.Items), len(v.Folders)), err)
				}
			}()
		}
		probe, err := d.Probe(a)
		if err == nil {
			_, err = probe.Revision(ctx)
		}
		if !checkInventory {
			var failure *syncing.APIError
			if errors.As(err, &failure) && failure.ResponseBody() != "" {
				err = fmt.Errorf("%w\nIdentity server response:\n%s", err, failure.ResponseBody())
			}
		}
		add(side, "API revision and TLS", a.Server, err)
	}
	return report
}

func validateCLIVersion(version string, err error) error {
	if err != nil {
		return err
	}
	parsed := vault.ParseCLIVersion(version)
	if parsed == "" {
		return fmt.Errorf("unrecognized CLI version %q", version)
	}
	parts := strings.Split(parsed, ".")
	year, _ := strconv.Atoi(parts[0])
	month, _ := strconv.Atoi(parts[1])
	if year < 2024 || year == 2024 && month < 12 {
		return fmt.Errorf("CLI %s predates SSH key support; use a supported modern CLI", version)
	}
	return nil
}
