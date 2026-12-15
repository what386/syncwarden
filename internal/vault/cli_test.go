package vault

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"syncwarden/internal/storage"
)

// Exercise real subprocess arguments, stdin and environment without an account.
func TestCLIProcess(t *testing.T) {
	if os.Getenv("SYNCWARDEN_CLI_HELPER") != "1" {
		return
	}
	args := os.Args
	for len(args) > 0 && args[0] != "--" {
		args = args[1:]
	}
	args = args[1:]
	fail := func() { fmt.Fprintln(os.Stderr, "secret-from-server DO-NOT-LOG"); os.Exit(1) }
	if os.Getenv("BW_CLIENTID") != "fixture-client" || os.Getenv("BW_CLIENTSECRET") != "fixture-secret" || os.Getenv("BW_PASSWORD") != "fixture-password" || os.Getenv("BW_UNEXPECTED") != "" || os.Getenv("BITWARDENCLI_UNEXPECTED") != "" {
		fail()
	}
	if os.Getenv("BITWARDENCLI_APPDATA_DIR") == "" {
		fail()
	}
	scenario := os.Getenv("SYNCWARDEN_CLI_SCENARIO")
	output := func(v any) { json.NewEncoder(os.Stdout).Encode(v); os.Exit(0) }
	switch args[0] {
	case "--version":
		fmt.Println("2025.12.0")
		os.Exit(0)
	case "logout", "config":
		os.Exit(0)
	case "sync":
		if scenario == "batch" {
			path := filepath.Join(os.Getenv("BITWARDENCLI_APPDATA_DIR"), "refreshes")
			count, _ := os.ReadFile(path)
			if len(count) >= 2 {
				fmt.Fprintln(os.Stderr, "Too many login requests (429)")
				os.Exit(1)
			}
			if err := os.WriteFile(path, append(count, 'x'), 0600); err != nil {
				fail()
			}
		}
		os.Exit(0)
	case "login":
		if scenario == "bad-login" {
			fmt.Fprintln(os.Stdout, "stdout should not replace stderr")
			fmt.Fprintln(os.Stderr, "invalid_client: API client credentials are invalid")
			os.Exit(1)
		}
		if scenario == "stdout-login-error" {
			fmt.Fprintln(os.Stdout, "FetchError: connect ECONNREFUSED 127.0.0.1:8080")
			os.Exit(1)
		}
		if scenario == "empty-login-error" {
			os.Exit(1)
		}
		if scenario == "slow-login" {
			time.Sleep(5 * time.Second)
		}
		if len(args) != 2 || args[1] != "--apikey" {
			fail()
		}
		if scenario == "empty-first-login" {
			path := filepath.Join(os.Getenv("BITWARDENCLI_APPDATA_DIR"), "login-attempt")
			if _, err := os.Stat(path); os.IsNotExist(err) {
				if err := os.WriteFile(path, nil, 0600); err != nil {
					fail()
				}
				os.Exit(0)
			}
		}
		if scenario == "empty-unlock-until-relogin" {
			path := filepath.Join(os.Getenv("BITWARDENCLI_APPDATA_DIR"), "login-attempt")
			attempts, _ := os.ReadFile(path)
			if err := os.WriteFile(path, append(attempts, 'x'), 0600); err != nil {
				fail()
			}
		}
		fmt.Println("You are logged in!")
		os.Exit(0)
	case "unlock":
		if os.Getenv("BW_SESSION") != "" || strings.Join(args, " ") != "unlock --passwordenv BW_PASSWORD --raw" {
			fail()
		}
		if scenario == "empty-first-unlock" {
			path := filepath.Join(os.Getenv("BITWARDENCLI_APPDATA_DIR"), "unlock-attempt")
			if _, err := os.Stat(path); os.IsNotExist(err) {
				if err := os.WriteFile(path, nil, 0600); err != nil {
					fail()
				}
				os.Exit(0)
			}
		}
		if scenario == "empty-unlock-until-relogin" {
			attempts, _ := os.ReadFile(filepath.Join(os.Getenv("BITWARDENCLI_APPDATA_DIR"), "login-attempt"))
			if len(attempts) < 2 {
				os.Exit(0)
			}
		}
		fmt.Println("fixture-session")
		os.Exit(0)
	}
	if os.Getenv("BW_SESSION") != "fixture-session" {
		fail()
	}
	switch args[0] {
	case "list":
		if args[1] == "items" {
			if scenario == "trash" {
				if !slices.Equal(args, []string{"list", "items", "--trash"}) {
					fail()
				}
				items := []Object{{"id": "existing", "deletedDate": "2026-01-01T00:00:00Z"}}
				if _, err := os.Stat(filepath.Join(os.Getenv("BITWARDENCLI_APPDATA_DIR"), "moved")); err == nil {
					items = append(items, Object{"id": "target", "deletedDate": "2026-01-01T00:00:00Z"})
				}
				output(items)
			}
			output([]Object{{"id": "item-id", "type": 2, "name": "Note", "secureNote": Object{"type": 0}}, {"id": "organization", "organizationId": "org", "type": 2, "name": "Org", "secureNote": Object{"type": 0}}, {"id": "trashed", "deletedDate": "2026-01-01", "type": 2, "name": "Trash", "secureNote": Object{"type": 0}}})
		}
		switch scenario {
		case "empty-no-folder-id":
			output([]Object{{"id": "folder-id", "name": "Work"}, {"object": "folder", "id": "", "name": "No Folder"}})
		case "null-no-folder-name":
			output([]Object{{"id": nil, "name": nil}, {"id": "folder-id", "name": "Work"}})
		case "missing-no-folder-name":
			output([]Object{{"id": nil}, {"id": "folder-id", "name": "Work"}})
		case "null-folder-name":
			output([]Object{{"id": "folder-id", "name": nil}})
		case "empty-folder-name":
			output([]Object{{"id": "folder-id", "name": ""}})
		case "missing-folder-id":
			output([]Object{{"name": "private folder title"}})
		case "invalid-folder-id":
			output([]Object{{"id": 123, "name": "private folder title"}})
		case "duplicate-folder-id":
			output([]Object{{"id": "folder-id", "name": "private folder title"}, {"id": "folder-id", "name": "other private title"}})
		}
		output([]Object{{"id": nil, "name": "No Folder"}})
	case "create":
		if args[1] == "attachment" {
			if len(args) != 6 || args[2] != "--file" || args[4] != "--itemid" {
				fail()
			}
			data, err := os.ReadFile(args[3])
			if err != nil || string(data) != "\x00\xfffixture" {
				fail()
			}
			output(Object{"id": args[5], "attachments": []any{Object{"id": "attachment-id", "fileName": filepath.Base(args[3])}}})
		}
		raw, _ := io.ReadAll(os.Stdin)
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
		if err != nil {
			fail()
		}
		var item Object
		if Decode(decoded, &item) != nil {
			fail()
		}
		item["id"] = "created-id"
		if scenario == "batch" {
			item["id"] = Text(item["name"])
		}
		if scenario == "drop-passkey" {
			delete(Obj(item["login"]), "fido2Credentials")
		}
		if scenario == "drop-ssh" {
			delete(item, "sshKey")
		}
		if scenario == "change-ssh" {
			Obj(item["sshKey"])["privateKey"] = "changed"
		}
		if scenario == "drop-notes" {
			delete(item, "notes")
		}
		if scenario == "move-folder" {
			item["folderId"] = "wrong-folder"
		}
		if err := os.WriteFile(filepath.Join(os.Getenv("BITWARDENCLI_APPDATA_DIR"), filepath.Base(Text(item["id"]))+".json"), mustJSON(item), 0600); err != nil {
			fail()
		}
		output(item)
	case "get":
		if args[1] == "item" {
			if scenario == "trash" && args[2] == "target" {
				output(trashFixtureItem())
			}
			data, err := os.ReadFile(filepath.Join(os.Getenv("BITWARDENCLI_APPDATA_DIR"), filepath.Base(args[2])+".json"))
			if err != nil {
				fail()
			}
			os.Stdout.Write(data)
			os.Exit(0)
		}
		if len(args) != 7 || args[3] != "--itemid" || args[5] != "--output" {
			fail()
		}
		if err := os.WriteFile(args[6], []byte{0, 255, 'f', 'i', 'x', 't', 'u', 'r', 'e'}, 0644); err != nil {
			fail()
		}
		os.Exit(0)
	case "delete":
		if scenario != "trash" || !slices.Equal(args, []string{"delete", "item", "target"}) {
			fail()
		}
		if err := os.WriteFile(filepath.Join(os.Getenv("BITWARDENCLI_APPDATA_DIR"), "moved"), nil, 0600); err != nil {
			fail()
		}
		os.Exit(0)
	}
	fail()
}

func mustJSON(v any) []byte { data, _ := json.Marshal(v); return data }

func trashFixtureItem() Object {
	return Object{"id": "target", "revisionDate": "2026-01-01T00:00:00Z", "type": 2,
		"name": "Note", "secureNote": Object{"type": 0}}
}

func TestCLIMoveToTrashVerifiesRevisionAndSoftDelete(t *testing.T) {
	c := processCLI(t)
	t.Setenv("SYNCWARDEN_CLI_SCENARIO", "trash")
	ctx := context.Background()
	if err := c.Login(ctx); err != nil {
		t.Fatal(err)
	}
	item := trashFixtureItem()
	item["revisionDate"] = "2025-12-31T00:00:00Z"
	if moved, err := c.MoveToTrash(ctx, []Object{item}); err == nil || len(moved) != 0 {
		t.Fatalf("allowed a stale destination revision: %v, %v", moved, err)
	}
	if trash, err := c.ListTrash(ctx, false); err != nil || len(trash) != 1 || !trash["existing"] {
		t.Fatalf("unexpected Trash inventory: %v, %v", trash, err)
	}
	if moved, err := c.MoveToTrash(ctx, []Object{trashFixtureItem()}); err != nil || !slices.Equal(moved, []string{"target"}) {
		t.Fatalf("soft-delete confirmation: %v, %v", moved, err)
	}
}

func processCLI(t *testing.T) *CLI {
	t.Helper()
	t.Setenv("SYNCWARDEN_CLI_HELPER", "1")
	t.Setenv("GORACE", "atexit_sleep_ms=0")
	t.Setenv("BW_UNEXPECTED", "inherited credential")
	t.Setenv("BITWARDENCLI_UNEXPECTED", "inherited setting")
	t.Setenv("BW_SESSION", "wrong inherited session")
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	script := filepath.Join(root, "bw")
	// Shell quoting is deliberate: the binary path is a filesystem value.
	quoted := "'" + strings.ReplaceAll(binary, "'", "'\"'\"'") + "'"
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexec "+quoted+" -test.run=^TestCLIProcess$ -- \"$@\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	c := NewCLI(storage.Account{CLI: script, Server: "https://fixture.invalid", ClientID: "fixture-client", ClientSecret: "fixture-secret", Password: "fixture-password"}, filepath.Join(root, "profile"), storage.Sync{CLITimeout: 5 * time.Second, LoginAttempts: 1})
	t.Cleanup(c.Close)
	return c
}

func TestCLITransportAndCredentialIsolation(t *testing.T) {
	c := processCLI(t)
	if err := c.Login(context.Background()); err != nil {
		t.Fatal(err)
	}
	v, err := c.Snapshot(context.Background())
	if err != nil || len(v.Items) != 1 {
		t.Fatalf("personal inventory %+v: %v", v, err)
	}
	id, err := c.CreateFolder(context.Background(), "Fixture folder")
	if err != nil || id != "created-id" {
		t.Fatalf("folder %q %v", id, err)
	}
	item := Object{"type": 1, "name": "Passkey fixture", "login": Object{"fido2Credentials": []any{Object{"credentialId": "key", "keyType": "public-key", "keyAlgorithm": "ECDSA", "keyCurve": "P-256", "keyValue": "fixture key", "rpId": "example.invalid", "creationDate": "2026-01-01T00:00:00Z", "counter": 0, "discoverable": true}}}}
	if _, err := c.CreateItem(context.Background(), item); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "file.bin")
	if err := c.Download(context.Background(), "created-id", "attachment-id", path); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("download not private")
	}
	if _, err := c.Upload(context.Background(), "created-id", path); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SYNCWARDEN_CLI_SCENARIO", "drop-passkey")
	if _, err := c.CreateItem(context.Background(), item); err == nil || !strings.Contains(err.Error(), "login") {
		t.Fatalf("passkey loss accepted: %v", err)
	}
}

func TestCLIRecoversFromEmptyUnlockOutput(t *testing.T) {
	c := processCLI(t)
	c.options.LoginAttempts = 2
	t.Setenv("SYNCWARDEN_CLI_SCENARIO", "empty-first-unlock")
	if err := c.Login(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c.session != "fixture-session" {
		t.Fatal("CLI did not recover a usable session")
	}
}

func TestCLIRecoversFromIncompleteLogin(t *testing.T) {
	for _, scenario := range []string{"empty-first-login", "empty-unlock-until-relogin"} {
		t.Run(scenario, func(t *testing.T) {
			c := processCLI(t)
			c.options.LoginAttempts = 2
			t.Setenv("SYNCWARDEN_CLI_SCENARIO", scenario)
			if err := c.Login(context.Background()); err != nil {
				t.Fatal(err)
			}
			if !c.RecoveredLogin() {
				t.Fatal("CLI did not report recovering the incomplete login")
			}
		})
	}
}

func TestCLICreateItemsVerifiesWithOneRefresh(t *testing.T) {
	c := processCLI(t)
	t.Setenv("SYNCWARDEN_CLI_SCENARIO", "batch")
	ctx := context.Background()
	if err := c.Login(ctx); err != nil {
		t.Fatal(err)
	}
	items := []Object{
		{"type": 2, "name": "first", "secureNote": Object{"type": 0}},
		{"type": 2, "name": "second", "secureNote": Object{"type": 0}},
	}
	saved, err := c.CreateItems(ctx, items)
	if err != nil || len(saved) != 2 || Text(saved[0]["id"]) != "first" || Text(saved[1]["id"]) != "second" {
		t.Fatalf("batch read-back failed: %v", err)
	}
	if count, err := os.ReadFile(filepath.Join(c.dir, "refreshes")); err != nil || len(count) != 2 {
		t.Fatalf("expected a refresh for login and one for verification: %q, %v", count, err)
	}
}

func TestCLIErrorsIncludeOutputAndRespectTimeout(t *testing.T) {
	for _, scenario := range []string{"bad-login", "stdout-login-error", "empty-login-error", "slow-login"} {
		t.Run(scenario, func(t *testing.T) {
			c := processCLI(t)
			t.Setenv("SYNCWARDEN_CLI_SCENARIO", scenario)
			c.options.CLITimeout = 100 * time.Millisecond
			start := time.Now()
			err := c.Login(context.Background())
			if err == nil {
				t.Fatal("login should fail")
			}
			if scenario == "bad-login" {
				if !strings.Contains(err.Error(), "invalid_client: API client credentials are invalid") || strings.Contains(err.Error(), "stdout should not replace stderr") {
					t.Fatalf("stderr not preferred: %v", err)
				}
			}
			if scenario == "stdout-login-error" && !strings.Contains(err.Error(), "FetchError: connect ECONNREFUSED 127.0.0.1:8080") {
				t.Fatalf("stdout fallback missing: %v", err)
			}
			if scenario == "bad-login" && !strings.Contains(err.Error(), "exit status 1") {
				t.Fatalf("exit status missing: %v", err)
			}
			if scenario == "slow-login" && !strings.Contains(err.Error(), "timed out after 100ms") {
				t.Fatalf("timeout missing: %v", err)
			}
			if time.Since(start) > 2*time.Second {
				t.Fatal("command timeout was not enforced")
			}
		})
	}
}

func TestCLIFolderInventory(t *testing.T) {
	for _, tc := range []struct{ scenario, errorText string }{
		{"empty-no-folder-id", ""},
		{"null-no-folder-name", ""},
		{"missing-no-folder-name", ""},
		{"null-folder-name", `folder 1 (name=null, id="folder-id"): name is null`},
		{"empty-folder-name", `folder 1 (name="", id="folder-id"): empty name`},
		{"missing-folder-id", `folder 1 (name="private folder title", id=<missing>): ID must be a nonempty string`},
		{"invalid-folder-id", `folder 1 (name="private folder title", id=123): ID must be a nonempty string`},
		{"duplicate-folder-id", `folder 2 (name="other private title", id="folder-id"): duplicate ID; first used by folder 1`},
	} {
		t.Run(tc.scenario, func(t *testing.T) {
			c := processCLI(t)
			t.Setenv("SYNCWARDEN_CLI_SCENARIO", tc.scenario)
			if err := c.Login(context.Background()); err != nil {
				t.Fatal(err)
			}
			v, err := c.Snapshot(context.Background())
			if tc.errorText == "" {
				if err != nil || len(v.Folders) != 1 || v.Folders[0].ID != "folder-id" {
					t.Fatalf("virtual folder was not filtered: %+v %v", v.Folders, err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.errorText) {
				t.Fatalf("wanted %q, got %v", tc.errorText, err)
			}
		})
	}
}

func TestCLIReadsBackSSHKeyMaterial(t *testing.T) {
	for _, scenario := range []string{"", "drop-ssh", "change-ssh"} {
		t.Run(scenario, func(t *testing.T) {
			c := processCLI(t)
			t.Setenv("SYNCWARDEN_CLI_SCENARIO", scenario)
			if err := c.Login(context.Background()); err != nil {
				t.Fatal(err)
			}
			_, err := c.CreateItem(context.Background(), Object{"type": 5, "name": "SSH fixture", "sshKey": Object{"privateKey": "secret private key", "publicKey": "public key", "keyFingerprint": "SHA256:fixture"}})
			if scenario == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else {
				if err == nil || !strings.Contains(err.Error(), "sshKey") {
					t.Fatalf("SSH key loss accepted: %v", err)
				}
				if strings.Contains(err.Error(), "secret private key") {
					t.Fatal("private key leaked")
				}
			}
		})
	}
}

func TestCACertificateEnvironmentIsAccountScoped(t *testing.T) {
	t.Setenv("NODE_EXTRA_CA_CERTS", "/ambient/root.crt")
	t.Setenv("NODE_USE_SYSTEM_CA", "")
	if err := os.Unsetenv("NODE_USE_SYSTEM_CA"); err != nil {
		t.Fatal(err)
	}
	source := NewCLI(storage.Account{}, "source", storage.Sync{})
	destination := NewCLI(storage.Account{CACert: "/destination/caddy-root.crt"}, "destination", storage.Sync{})
	for _, tc := range []struct {
		cli      *CLI
		expected string
	}{{source, "/ambient/root.crt"}, {destination, "/destination/caddy-root.crt"}, {source, "/ambient/root.crt"}} {
		found := 0
		environment := tc.cli.environment()
		if !slices.Contains(environment, "NODE_USE_SYSTEM_CA=1") {
			t.Fatal("expected the CLI to use system CAs by default")
		}
		for _, value := range environment {
			if strings.HasPrefix(value, "NODE_EXTRA_CA_CERTS=") {
				found++
				if value != "NODE_EXTRA_CA_CERTS="+tc.expected {
					t.Fatalf("wrong account's CA: %s", value)
				}
			}
		}
		if found != 1 {
			t.Fatalf("expected one CA setting, got %d", found)
		}
	}
	t.Setenv("NODE_USE_SYSTEM_CA", "0")
	if environment := source.environment(); !slices.Contains(environment, "NODE_USE_SYSTEM_CA=0") ||
		slices.Contains(environment, "NODE_USE_SYSTEM_CA=1") {
		t.Fatal("expected the explicit system CA setting to be preserved")
	}
}

func TestEveryItemTypeIsReadBack(t *testing.T) {
	for kind, field := range map[int]string{1: "login", 2: "secureNote", 3: "card", 4: "identity", 5: "sshKey"} {
		for _, scenario := range []string{"", "drop-notes", "move-folder"} {
			t.Run(fmt.Sprintf("%s/%s", field, scenario), func(t *testing.T) {
				c := processCLI(t)
				t.Setenv("SYNCWARDEN_CLI_SCENARIO", scenario)
				if err := c.Login(context.Background()); err != nil {
					t.Fatal(err)
				}
				data := Object{}
				if kind == 2 {
					data["type"] = 0
				}
				if kind == 5 {
					data["privateKey"] = "private-key-fixture"
				}
				item := Object{"type": kind, "name": "Fixture", "notes": "private-note-fixture", "folderId": "folder-id", field: data}
				_, err := c.CreateItem(context.Background(), item)
				if scenario == "" {
					if err != nil {
						t.Fatal(err)
					}
				} else {
					if err == nil || !strings.Contains(err.Error(), "server readback did not preserve") {
						t.Fatalf("dropped or moved data accepted: %v", err)
					}
					if strings.Contains(err.Error(), "private-note-fixture") || strings.Contains(err.Error(), "private-key-fixture") {
						t.Fatal("payload leaked")
					}
				}
			})
		}
	}
}

func TestCLIInventoryShapeFixtures(t *testing.T) {
	for _, name := range []string{"null-folder-id", "empty-folder-id"} {
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("testdata", name+".json"))
			if err != nil {
				t.Fatal(err)
			}
			var raw struct {
				Items   []Object
				Folders []Object
			}
			if err := Decode(data, &raw); err != nil {
				t.Fatal(err)
			}
			v, err := snapshotInventory(raw.Items, raw.Folders)
			if err != nil || len(v.Items) != 5 || len(v.Folders) != 1 {
				t.Fatalf("fixture unsupported: %v", err)
			}
		})
	}
}

func TestSnapshotReportsFolderAndItemProblemsTogether(t *testing.T) {
	_, err := snapshotInventory([]Object{{"id": "unknown-item", "name": "Unsupported", "type": 99}}, []Object{{"name": "Missing ID"}, {"id": "bad-folder", "name": nil}})
	for _, want := range []string{"Missing ID", "bad-folder", "unknown-item", "99 (unknown)"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("missing %q in %v", want, err)
		}
	}
}
