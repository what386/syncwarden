package command

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"syncwarden/internal/syncing"
	"syncwarden/internal/vault"
	"syncwarden/internal/version"
)

func TestArguments(t *testing.T) {
	for _, tc := range []struct {
		args     []string
		code     int
		contains string
	}{
		{[]string{"--help"}, 0, "Usage:"},
		{[]string{"--config", "/does-not-exist/settings.json", "--version"}, 0, version.String() + "\n"},
		{nil, 2, "Usage:"},
		{[]string{"--config"}, 2, "requires a path"},
		{[]string{"unsupported"}, 2, "Usage:"},
		{[]string{"sync", "--bad"}, 1, "unknown command argument"},
		{[]string{"decrypt-backup", "x"}, 1, "requires a backup path"},
		{[]string{"--config", "/does-not-exist/settings.json", "sync"}, 1, "cannot read settings file"},
	} {
		var out, err bytes.Buffer
		if code := Run(context.Background(), tc.args, &out, &err); code != tc.code {
			t.Fatalf("%v: exit %d, want %d", tc.args, code, tc.code)
		}
		if !strings.Contains(out.String()+err.String(), tc.contains) {
			t.Fatalf("%v: output %q %q", tc.args, &out, &err)
		}
	}
}

func TestRecoveryCommandNeedsOnlyBackupPassword(t *testing.T) {
	root := t.TempDir()
	cfg := filepath.Join(root, "recovery.json")
	output := filepath.Join(root, "vault.json")
	if err := os.WriteFile(cfg, []byte(`{"backup":{"password":"test-backup-password"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"--config=" + cfg, "decrypt-backup", "../backup/testdata/python-v1.swb", "--output", output, "--attachments-dir", filepath.Join(root, "files")}
	var out, stderr bytes.Buffer
	if code := Run(context.Background(), args, &out, &stderr); code != 0 {
		t.Fatalf("recovery failed %d: %s", code, &stderr)
	}
	if _, err := os.Stat(output); err != nil {
		t.Fatal(err)
	}
	if code := Run(context.Background(), args, &out, &stderr); code == 0 {
		t.Fatal("recovery overwrote existing output")
	}
}

func TestHumanAndJSONReports(t *testing.T) {
	report := syncing.Report{Status: "success", PlannedItems: 1, Actions: []vault.Action{{Action: "add", Kind: "item", Name: "Example", SourceID: "source-id", Reason: "content differs; destination preserved"}}}
	var out bytes.Buffer
	if err := writeReport(&out, report, false); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"add item", `"Example"`, "source-id", "destination preserved", "planned 1 items"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %q: %s", want, &out)
		}
	}
	out.Reset()
	if err := writeReport(&out, report, true); err != nil {
		t.Fatal(err)
	}
	var decoded syncing.Report
	if err := json.Unmarshal(out.Bytes(), &decoded); err != nil || len(decoded.Actions) != 1 {
		t.Fatalf("invalid JSON: %v", err)
	}
}
