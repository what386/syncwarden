package backup

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"syncwarden/internal/storage"
	"syncwarden/internal/vault"
)

func validVault() vault.Vault {
	return vault.Vault{Items: []vault.Object{{"id": "item", "type": 1, "name": "Secret", "login": vault.Object{"password": "never-plaintext"}}}, Folders: []vault.Folder{}}
}

const roleA = "endpoint-11111111111111111111111111111111"
const roleB = "endpoint-22222222222222222222222222222222"

func TestAuthenticatedRoundTripAndTampering(t *testing.T) {
	root := t.TempDir()
	path, err := Write(validVault(), root, "password", roleA, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	got, err := Read(path, "password")
	if err != nil || vault.Text(vault.Obj(got.Items[0]["login"])["password"]) != "never-plaintext" {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if bytes.Contains(data, []byte("never-plaintext")) {
		t.Fatal("plaintext archive")
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0600 {
		t.Fatal("backup not private")
	}
	if _, err := Read(path, "wrong"); err == nil {
		t.Fatal("wrong password accepted")
	}
	data[len(data)-1] ^= 1
	os.WriteFile(path, data, 0600)
	if _, err := Read(path, "password"); err == nil {
		t.Fatal("corrupt archive accepted")
	}
}

func TestPythonBackupCompatibilityAndBinaryRecovery(t *testing.T) {
	v, err := Read("testdata/python-v1.swb", "test-backup-password")
	if err != nil {
		t.Fatal(err)
	}
	expected, _ := os.ReadFile("testdata/python-v1.json")
	var want vault.Vault
	if err := vault.Decode(expected, &want); err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(v)
	b, _ := json.Marshal(want)
	if !bytes.Equal(a, b) {
		t.Fatal("Python backup contents changed")
	}
	root := t.TempDir()
	if err := Recover("testdata/python-v1.swb", "test-backup-password", filepath.Join(root, "vault.json"), filepath.Join(root, "files")); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(root, "files", "attachment-000000", "example.bin"))
	if err != nil || !bytes.Equal(data, []byte("\x00\xffpython-compatible attachment\n")) {
		t.Fatal("binary recovery failed", err)
	}
	if err := Extract(v, filepath.Join(root, "files")); err == nil {
		t.Fatal("recovery overwrote a directory")
	}
	v.AttachmentData[0].Data = []byte("bad")
	if err := Extract(v, filepath.Join(root, "bad")); err == nil {
		t.Fatal("invalid attachment checksum accepted")
	}
	if _, err := os.Stat(filepath.Join(root, "bad")); !os.IsNotExist(err) {
		t.Fatal("invalid extraction wrote files")
	}
}
func TestEmptyAttachmentsAndUnsafeRecoveryPaths(t *testing.T) {
	v := validVault()
	hash := sha256.Sum256(nil)
	v.Items[0]["attachments"] = []any{vault.Object{"id": "file", "fileName": "empty", "sha256": hex.EncodeToString(hash[:])}}
	v.AttachmentData = []vault.AttachmentData{{ItemID: "item", AttachmentID: "file", Data: []byte{}}}
	root := t.TempDir()
	if err := Extract(v, filepath.Join(root, "empty")); err != nil {
		t.Fatal(err)
	}
	if err := Recover("testdata/python-v1.swb", "test-backup-password", filepath.Join(root, "out", "manifest.json"), filepath.Join(root, "out")); err == nil {
		t.Fatal("overlapping recovery paths accepted")
	}
}

var now = time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC)

func archive(t *testing.T, root, role string, date time.Time) string {
	t.Helper()
	stamp := date.Format("20060102T150405") + fmt.Sprintf("%06dZ", date.Nanosecond()/1000)
	path := filepath.Join(root, "bw_export_"+role+"_"+stamp+"_00000000000000000000000000000001.swb")
	if err := os.WriteFile(path, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}
func TestTieredRetentionUnionPerVault(t *testing.T) {
	root := t.TempDir()
	policy := storage.Backup{Rules: []storage.Rule{{Period: "daily", Keep: 7}, {Period: "weekly", Keep: 4}, {Period: "monthly", Keep: 1}}}
	for _, role := range []string{roleA, roleB} {
		for age := 0; age < 60; age++ {
			archive(t, root, role, now.AddDate(0, 0, -age))
		}
	}
	removed, err := Prune(root, policy, nil, now, roleA, roleB)
	if err != nil || removed != 102 {
		t.Fatalf("wrong retained union %d %v", removed, err)
	}
	expected := map[string]bool{"2026-11-05": true, "2026-11-06": true, "2026-11-07": true, "2026-11-08": true, "2026-11-09": true, "2026-11-10": true, "2026-11-11": true, "2026-11-01": true, "2026-10-25": true}
	files, _ := filepath.Glob(filepath.Join(root, "*.swb"))
	for _, path := range files {
		r, _ := record(path)
		if !expected[Bucket(r.Created, "daily")] {
			t.Fatal("unexpected retained backup")
		}
	}
}
func TestAgeCapsNewestProtectionUnknownFilesAndFuture(t *testing.T) {
	root := t.TempDir()
	latest := archive(t, root, roleA, now)
	old := archive(t, root, roleA, now.AddDate(0, 0, -20))
	protected := archive(t, root, roleA, now.AddDate(0, 0, -90))
	future := archive(t, root, roleA, now.AddDate(0, 0, 1))
	unrelated := filepath.Join(root, "do-not-delete.txt")
	os.WriteFile(unrelated, []byte("keep"), 0600)
	link := filepath.Join(root, "bw_export_"+roleA+"_20000101T000000000000Z_00000000000000000000000000000001.swb")
	os.Symlink(unrelated, link)
	policy := storage.Backup{Rules: []storage.Rule{{Period: "weekly", Keep: 4, MaxAgeDays: 14}}}
	if _, err := Prune(root, policy, []string{protected}, now, roleA, roleB); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatal("expired file retained")
	}
	for _, path := range []string{latest, protected, future, unrelated, link} {
		if _, err := os.Lstat(path); err != nil {
			t.Fatal("protected file removed", path)
		}
	}
}
func TestCalendarBoundariesAndDerivedBackupCadence(t *testing.T) {
	if Bucket(time.Date(2021, 1, 1, 0, 0, 0, 0, time.UTC), "weekly") != "2020-W53" {
		t.Fatal("ISO week year broken")
	}
	root := t.TempDir()
	paths := map[string]string{roleA: archive(t, root, roleA, now), roleB: archive(t, root, roleB, now)}
	policy := storage.Backup{Rules: []storage.Rule{{Period: "daily", Keep: 7}}}
	if !Due(root, root, "identity", policy, now, roleA, roleB) {
		t.Fatal("missing marker not due")
	}
	if err := SaveSet(root, root, "identity", paths, now); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		period string
		later  time.Time
	}{{"daily", now.AddDate(0, 0, 1)}, {"weekly", now.AddDate(0, 0, 7)}, {"monthly", now.AddDate(0, 1, 0)}} {
		policy.Rules = []storage.Rule{{Period: tc.period, Keep: 1}}
		if Due(root, root, "identity", policy, now.Add(time.Minute), roleA, roleB) || !Due(root, root, "identity", policy, tc.later, roleA, roleB) {
			t.Fatal("cadence incorrect", tc.period)
		}
	}
	if !Due(root, root, "different", policy, now, roleA, roleB) {
		t.Fatal("changed account reused backups")
	}
	os.Remove(paths[roleB])
	if !Due(root, root, "identity", policy, now, roleA, roleB) {
		t.Fatal("missing archive reused")
	}
}

func TestDisabledPolicyNeverCapturesOrPrunes(t *testing.T) {
	root := t.TempDir()
	policy := storage.Backup{Rules: []storage.Rule{{Period: "daily", Keep: 0}}}
	if Due(root, root, "identity", policy, now, roleA, roleB) {
		t.Fatal("disabled backups are due without a marker")
	}
	old := archive(t, root, roleA, now.AddDate(0, 0, -2))
	archive(t, root, roleA, now.AddDate(0, 0, -1))
	if removed, err := Prune(root, policy, nil, now, roleA, roleB); err != nil || removed != 0 {
		t.Fatalf("disabled pruning: %d %v", removed, err)
	}
	if _, err := os.Stat(old); err != nil {
		t.Fatal("disabled pruning removed old archive")
	}
}
