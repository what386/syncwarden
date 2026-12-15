//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"syncwarden/internal/backup"
	"syncwarden/internal/services"
	"syncwarden/internal/storage"
	"syncwarden/internal/syncing"
	"syncwarden/internal/vault"
)

func create(t *testing.T, a *account, item vault.Object) vault.Object {
	t.Helper()
	result, err := a.cli.CreateItem(context.Background(), item)
	if err != nil {
		t.Fatal(err)
	}
	return result
}
func find(t *testing.T, v vault.Vault, name string) vault.Object {
	t.Helper()
	for _, item := range v.Items {
		if vault.Text(item["name"]) == name {
			return item
		}
	}
	t.Fatalf("missing item %q", name)
	return nil
}
func count(v vault.Vault, name string) int {
	n := 0
	for _, item := range v.Items {
		if vault.Text(item["name"]) == name {
			n++
		}
	}
	return n
}

func seedVault(t *testing.T, source *account) (login, sshFields vault.Object, blobs [][]byte) {
	t.Helper()
	folder, err := source.cli.CreateFolder(context.Background(), "Fixture folder")
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	passkey := vault.Object{"credentialId": syncing.DeviceID("fixture credential"), "keyType": "public-key", "keyAlgorithm": "ECDSA", "keyCurve": "P-256", "keyValue": base64.RawURLEncoding.EncodeToString(keyDER), "rpId": "example.invalid", "userHandle": base64.RawURLEncoding.EncodeToString([]byte("fixture user")), "userName": "fixture@example.invalid", "rpName": "Fixture", "userDisplayName": "Fixture user", "counter": "0", "discoverable": "true", "creationDate": "2026-01-01T00:00:00.000Z"}
	login = create(t, source, vault.Object{"type": 1, "name": "Login with passkey", "folderId": folder, "notes": "synthetic data", "login": vault.Object{"username": "fixture", "password": "old fixture password", "uris": []any{vault.Object{"uri": "https://example.invalid"}}, "fido2Credentials": []any{passkey}}})
	create(t, source, vault.Object{"type": 2, "name": "Secure note", "secureNote": vault.Object{"type": 0}, "notes": "fixture note"})
	create(t, source, vault.Object{"type": 3, "name": "Card", "card": vault.Object{"cardholderName": "Fixture", "number": "4111111111111111", "brand": "Visa", "expMonth": "12", "expYear": "2030", "code": "123"}})
	create(t, source, vault.Object{"type": 4, "name": "Identity", "identity": vault.Object{"firstName": "Fixture", "lastName": "Person", "email": "fixture@example.invalid"}})
	sshPublic, sshPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshDER, err := x509.MarshalPKCS8PrivateKey(sshPrivate)
	if err != nil {
		t.Fatal(err)
	}
	// SSH public keys encode the algorithm and key as length-prefixed strings.
	wire := binary.BigEndian.AppendUint32(nil, uint32(len("ssh-ed25519")))
	wire = append(wire, []byte("ssh-ed25519")...)
	wire = binary.BigEndian.AppendUint32(wire, uint32(len(sshPublic)))
	wire = append(wire, sshPublic...)
	digest := sha256.Sum256(wire)
	sshFields = vault.Object{"privateKey": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: sshDER})), "publicKey": "ssh-ed25519 " + base64.StdEncoding.EncodeToString(wire) + " fixture", "keyFingerprint": "SHA256:" + base64.RawStdEncoding.EncodeToString(digest[:])}
	create(t, source, vault.Object{"type": 5, "name": "SSH key", "sshKey": sshFields})
	blobs = [][]byte{[]byte("first attachment\x00\xff"), []byte("different contents, same filename\n")}
	for i, blob := range blobs {
		dir := filepath.Join(source.e.root, "uploads", string(rune('a'+i)))
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "duplicate.bin")
		if err := os.WriteFile(path, blob, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := source.cli.Upload(context.Background(), vault.Text(login["id"]), path); err != nil {
			t.Fatal(err)
		}
	}
	return login, sshFields, blobs
}

func TestDisposableVaults(t *testing.T) {
	t.Parallel()
	e := newEnvironment(t)
	source, dest := e.account("source"), e.account("destination")
	login, sshFields, blobs := seedVault(t, source)
	sentinel := create(t, dest, vault.Object{"type": 2, "name": "Destination sentinel", "secureNote": vault.Object{"type": 0}, "notes": "preserve me"})
	configPath := e.config(source, dest)
	configured, err := storage.Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	firstRole := syncing.EndpointRoles(configured)[0]

	sync := func(dry bool) syncing.Report {
		e.t.Helper()
		args := []string{"--config", configPath, "sync", "--json"}
		if dry {
			args = append(args, "--dry-run")
		}
		var report syncing.Report
		if err := json.Unmarshal(e.run(4*time.Minute, nil, e.binary, args...), &report); err != nil {
			e.t.Fatal(err)
		}
		if report.Status != "success" {
			e.t.Fatalf("unsuccessful report: %+v", report)
		}
		return report
	}

	e.scenario("doctor checks the generated accounts", func(t *testing.T) {
		var report services.DoctorReport
		data := e.run(3*time.Minute, nil, e.binary, "--config", configPath, "doctor", "--json")
		if err := json.Unmarshal(data, &report); err != nil {
			t.Fatal(err)
		}
		if report.Status != "success" || len(report.Checks) != 10 {
			t.Fatalf("doctor failed: %+v", report)
		}
	})
	e.scenario("preview captures complete backups without writing", func(t *testing.T) {
		report := sync(true)
		if report.PlannedItems != 6 || report.PlannedAttachments != 2 || report.PlannedPasskeys != 1 || report.AddedItems != 0 || !report.BackupCreated {
			t.Fatalf("unexpected preview %+v", report)
		}
		if got := dest.snapshot(); len(got.Items) != 1 {
			t.Fatalf("dry run changed destination: %d items", len(got.Items))
		}
		v, err := backup.Read(report.BackupPaths[firstRole], "disposable-test-backup-password")
		if err != nil {
			t.Fatal(err)
		}
		if len(v.Items) != 5 || len(v.AttachmentData) != 2 {
			t.Fatal("backup lacks source items or attachment bytes")
		}
		out, files := filepath.Join(e.root, "recovered.json"), filepath.Join(e.root, "recovered-files")
		e.run(time.Minute, nil, e.binary, "--config", configPath, "decrypt-backup", report.BackupPaths[firstRole], "--output", out, "--attachments-dir", files)
		for _, blob := range blobs {
			found := false
			for _, entry := range v.AttachmentData {
				found = found || bytes.Equal(entry.Data, blob)
			}
			if !found {
				t.Fatal("backup changed binary attachment")
			}
		}
	})
	e.scenario("copy all formats files and passkey then repeat", func(t *testing.T) {
		report := sync(false)
		if report.AddedItems != 6 || report.AddedAttachments != 2 || report.AddedPasskeys != 1 {
			t.Fatalf("unexpected copy %+v", report)
		}
		v := dest.snapshot()
		if len(v.Items) != 6 || vault.Text(find(t, v, "Destination sentinel")["id"]) != vault.Text(sentinel["id"]) {
			t.Fatal("destination sentinel was changed")
		}
		copied := find(t, v, "Login with passkey")
		for field, expected := range sshFields {
			if vault.Obj(find(t, v, "SSH key")["sshKey"])[field] != expected {
				t.Fatalf("persisted SSH field %s differs", field)
			}
		}
		a, _ := vault.ComparableCredentials(login)
		b, _ := vault.ComparableCredentials(copied)
		x, _ := json.Marshal(a)
		y, _ := json.Marshal(b)
		if !bytes.Equal(x, y) {
			t.Fatal("persisted passkey material differs")
		}
		staged, err := vault.Collect(context.Background(), v, dest.cli, filepath.Join(e.root, "verify"))
		if err != nil {
			t.Fatal(err)
		}
		bundle, err := vault.Bundle(v, staged)
		if err != nil {
			t.Fatal(err)
		}
		if len(bundle.AttachmentData) != 2 {
			t.Fatal("missing copied attachments")
		}
		for _, blob := range blobs {
			found := false
			for _, entry := range bundle.AttachmentData {
				found = found || bytes.Equal(blob, entry.Data)
			}
			if !found {
				t.Fatal("destination attachment bytes differ")
			}
		}
		report = sync(false)
		if report.AddedItems != 0 || report.AddedAttachments != 0 || report.AddedFolders != 0 {
			t.Fatalf("repeat was not idempotent: %+v", report)
		}
	})
	e.scenario("destination deletion is repaired", func(t *testing.T) {
		item := find(t, dest.snapshot(), "Card")
		dest.fixtureCommand(nil, "delete", "item", vault.Text(item["id"]))
		dest.fixtureCommand(nil, "delete", "item", vault.Text(item["id"]), "--permanent")
		if count(dest.snapshot(), "Card") != 0 {
			t.Fatal("fixture deletion did not persist")
		}
		if report := sync(false); report.AddedItems != 1 {
			t.Fatalf("missing item was not restored: %+v", report)
		}
	})
	e.scenario("source changes add a copy and deletion preserves destination", func(t *testing.T) {
		item := find(t, source.snapshot(), "Secure note")
		item["notes"] = "changed at source"
		data, _ := json.Marshal(item)
		source.fixtureCommand([]byte(base64.StdEncoding.EncodeToString(data)+"\n"), "edit", "item", vault.Text(item["id"]))
		if report := sync(false); report.AddedItems != 2 {
			t.Fatalf("source change was not added: %+v", report)
		}
		if count(dest.snapshot(), "Secure note") != 2 {
			t.Fatal("existing destination entry was overwritten")
		}
		source.fixtureCommand(nil, "delete", "item", vault.Text(item["id"]))
		source.fixtureCommand(nil, "delete", "item", vault.Text(item["id"]), "--permanent")
		if report := sync(false); report.AddedItems != 1 {
			t.Fatalf("unexpected additions after source deletion: %+v", report)
		}
		if count(dest.snapshot(), "Secure note") != 2 {
			t.Fatal("source deletion removed destination copies")
		}
	})
	e.scenario("revision endpoints and independent backup capture", func(t *testing.T) {
		cfg, err := storage.Load(configPath)
		if err != nil {
			t.Fatal(err)
		}
		probe, err := syncing.NewAPI(cfg.Endpoints[0].Account, syncing.DeviceID("e2e probe"), 10*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		before, err := probe.Revision(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		create(t, source, vault.Object{"type": 2, "name": "Revision trigger", "secureNote": vault.Object{"type": 0}})
		after, err := probe.Revision(context.Background())
		if err != nil || after <= before {
			t.Fatalf("revision did not advance: %d -> %d (%v)", before, after, err)
		}
		s := syncing.NewSynchronizer(cfg, nil)
		s.Now = func() time.Time { return time.Now().UTC().AddDate(0, 0, 1) }
		report, err := s.Do(context.Background(), false, true)
		if err != nil {
			t.Fatal(err)
		}
		if !report.BackupCreated || report.AddedItems != 0 || count(dest.snapshot(), "Revision trigger") != 0 {
			t.Fatalf("backup-only capture wrote destination or missed backup: %+v", report)
		}
	})
	e.scenario("watcher handles a new revision and stops on signal", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, e.binary, "--config", configPath, "run")
		var logs bytes.Buffer
		cmd.Stdout = &logs
		cmd.Stderr = &logs
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		exited := false
		t.Cleanup(func() {
			if !exited {
				cmd.Process.Kill()
				<-done
			}
		})
		deadline := time.Now().Add(2 * time.Minute)
		found := false
		for time.Now().Before(deadline) {
			if count(dest.snapshot(), "Revision trigger") == 1 {
				found = true
				break
			}
			time.Sleep(time.Second)
		}
		if !found {
			t.Fatal("watcher did not copy pending source item")
		}
		create(t, source, vault.Object{"type": 2, "name": "While watching", "secureNote": vault.Object{"type": 0}})
		deadline = time.Now().Add(2 * time.Minute)
		found = false
		for time.Now().Before(deadline) {
			if count(dest.snapshot(), "While watching") == 1 {
				found = true
				break
			}
			time.Sleep(time.Second)
		}
		if !found {
			t.Fatal("watcher missed source revision change")
		}
		if err := cmd.Process.Signal(os.Interrupt); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			exited = true
			if err != nil {
				t.Fatalf("watcher failed: %v\n%s", err, logs.Bytes())
			}
		case <-time.After(45 * time.Second):
			t.Fatal("watcher did not stop gracefully")
		}
	})

}

func editFixtureItem(t *testing.T, account *account, saved vault.Object, edit func(vault.Object)) {
	t.Helper()
	item := vault.Clone(saved)
	edit(item)
	data, err := json.Marshal(item)
	if err != nil {
		t.Fatal(err)
	}
	account.fixtureCommand([]byte(base64.StdEncoding.EncodeToString(data)+"\n"), "edit", "item", vault.Text(item["id"]))
}

func TestDisposableVaultEditPropagation(t *testing.T) {
	t.Parallel()
	e := newEnvironment(t)
	source, dest := e.account("edit-source"), e.account("edit-destination")
	item := vault.Object{"type": 2, "name": "Shared note", "notes": "baseline", "secureNote": vault.Object{"type": 0}}
	a := create(t, source, item)
	b := create(t, dest, item)
	cfg, err := storage.Load(e.config(source, dest))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Sync.PropagateEdits = true
	cfg.Backup.Rules = nil
	s := syncing.NewSynchronizer(cfg, nil)
	ctx := context.Background()
	syncItems := func() syncing.Report {
		t.Helper()
		report, err := s.Do(ctx, false, false)
		if err != nil {
			t.Fatal(err)
		}
		return report
	}
	edit := func(account *account, saved vault.Object, content string) {
		t.Helper()
		editFixtureItem(t, account, saved, func(item vault.Object) { item["notes"] = content })
	}
	if report := syncItems(); report.AddedItems != 0 || report.UpdatedItems != 0 {
		t.Fatalf("initial matching copies: %+v", report)
	}
	edit(source, a, "one vault edited")
	if report := syncItems(); report.UpdatedItems != 1 || report.AddedItems != 0 {
		t.Fatalf("edit did not propagate in place: %+v", report)
	}
	if saved := find(t, dest.snapshot(), "Shared note"); saved["id"] != b["id"] || saved["notes"] != "one vault edited" {
		t.Fatal("destination ID or content was not preserved")
	}
	a = find(t, source.snapshot(), "Shared note")
	b = find(t, dest.snapshot(), "Shared note")
	stale := vault.Clone(b)
	edit(source, a, "first concurrent edit")
	edit(dest, b, "second concurrent edit")
	payload, err := vault.Payload(stale)
	if err != nil {
		t.Fatal(err)
	}
	payload["notes"] = "stale write"
	results, err := dest.cli.EditItems(ctx, []vault.ItemEdit{{Before: stale, Payload: payload}})
	if err != nil || len(results) != 1 || results[0].Conflict == "" {
		t.Fatalf("stale destination was not rejected: %+v, %v", results, err)
	}
	if report := syncItems(); len(report.Conflicts) != 1 || report.UpdatedItems != 0 {
		t.Fatalf("conflicting versions were not preserved: %+v", report)
	}
	conflicts, err := s.InspectConflicts(ctx)
	if err != nil || len(conflicts.Conflicts) != 1 || len(conflicts.Conflicts[0].Versions) != 2 {
		t.Fatalf("inspect conflicts: %v", err)
	}
	conflict := conflicts.Conflicts[0]
	choice := syncing.ConflictChoice{Group: conflict.Group, Version: conflict.Versions[0].Role, Stamp: conflict.Stamp}
	edit(dest, find(t, dest.snapshot(), "Shared note"), "edited after conflict preview")
	if report, err := s.ResolveConflict(ctx, choice); !errors.Is(err, syncing.ErrConflictChanged) || report.UpdatedItems != 0 {
		t.Fatalf("stale conflict selection was not rejected: %+v, %v", report, err)
	}
	if saved := find(t, dest.snapshot(), "Shared note"); saved["id"] != b["id"] || saved["notes"] != "edited after conflict preview" {
		t.Fatal("stale conflict selection overwrote the destination")
	}
	conflicts, err = s.InspectConflicts(ctx)
	if err != nil || len(conflicts.Conflicts) != 1 {
		t.Fatalf("refresh conflict: %+v, %v", conflicts, err)
	}
	choice.Group, choice.Stamp = conflicts.Conflicts[0].Group, conflicts.Conflicts[0].Stamp
	report, err := s.ResolveConflict(ctx, choice)
	if err != nil || report.UpdatedItems != 1 || len(report.Conflicts) != 0 {
		t.Fatalf("resolve conflict: %+v, %v", report, err)
	}
	if saved := find(t, dest.snapshot(), "Shared note"); saved["notes"] != "first concurrent edit" || saved["id"] != b["id"] {
		t.Fatal("selected version did not replace the destination in place")
	}
}
