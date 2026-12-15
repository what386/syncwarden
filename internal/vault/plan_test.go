package vault

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func testItem(id, password, folder string) Object {
	var folderID any
	if folder != "" {
		folderID = folder
	}
	return Object{"id": id, "type": 1, "name": "Example", "folderId": folderID, "login": Object{"username": "alice", "password": password, "totp": "seed", "uris": []any{Object{"uri": "https://example.com", "match": nil}}}}
}
func testVault(items ...Object) Vault {
	return Vault{Items: append([]Object{}, items...), Folders: []Folder{}}
}
func testKey(id string) Object {
	return Object{"credentialId": id, "keyType": "public-key", "keyAlgorithm": "ECDSA", "keyCurve": "P-256", "keyValue": "private-key", "rpId": "example.com", "counter": "0", "discoverable": "true", "creationDate": "2025-01-01T00:00:00Z"}
}
func attach(id, name string, data []byte) Object {
	hash := sha256.Sum256(data)
	return Object{"id": id, "fileName": name, "sha256": hex.EncodeToString(hash[:])}
}
func TestIdenticalContentAcrossIDsAndDates(t *testing.T) {
	src, dst := testVault(testItem("source", "secret", "sf")), testVault(testItem("dest", "secret", "df"))
	src.Folders = []Folder{{"sf", "Work"}}
	dst.Folders = []Folder{{"df", "Work"}}
	dst.Items[0]["revisionDate"] = "later"
	dst.Items[0]["creationDate"] = "today"
	Obj(dst.Items[0]["login"])["passwordRevisionDate"] = "yesterday"
	p, err := BuildPlan(src, dst, 0)
	if err != nil || len(p.Items) != 0 || p.Skipped != 1 || len(p.Folders) != 0 {
		t.Fatalf("identical items not skipped: %+v %v", p, err)
	}
}
func TestChangesAddCopiesWithoutUpdatingExistingItems(t *testing.T) {
	source := testVault(testItem("source", "new", ""))
	dest := testVault(testItem("dest", "old", ""))
	before, _ := json.Marshal(dest)
	p, err := BuildPlan(source, dest, 0)
	after, _ := json.Marshal(dest)
	if err != nil || len(p.Items) != 1 || string(before) != string(after) {
		t.Fatal("destination changed during planning")
	}
	if p.Items[0].Payload["id"] != nil {
		t.Fatal("source ID leaked into create payload")
	}
}
func TestDuplicatesFoldersAndLimit(t *testing.T) {
	source := testVault(testItem("a", "same", ""), testItem("b", "same", ""), testItem("c", "different", ""))
	source.Folders = []Folder{{"one", "Empty"}, {"two", "Empty"}}
	p, err := BuildPlan(source, testVault(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Items) != 1 || p.Skipped != 1 || p.Limited != 1 || len(p.Folders) != 1 {
		t.Fatalf("wrong deduplication/limit: %+v", p)
	}
}
func TestPasskeysPreservedAndOrderCountersIgnored(t *testing.T) {
	source, dest := testItem("source", "secret", ""), testItem("dest", "secret", "")
	Obj(source["login"])["fido2Credentials"] = []any{testKey("one"), testKey("two")}
	keys := []any{testKey("two"), testKey("one")}
	Obj(keys[0])["counter"] = "123"
	Obj(keys[0])["creationDate"] = "different serialization"
	Obj(dest["login"])["fido2Credentials"] = keys
	p, err := BuildPlan(testVault(source), testVault(dest), 0)
	if err != nil || len(p.Items) != 0 {
		t.Fatal("passkey metadata caused duplicate", err)
	}
	Obj(keys[0])["keyValue"] = "different key"
	p, err = BuildPlan(testVault(source), testVault(dest), 0)
	if err != nil || len(p.Items) != 1 {
		t.Fatal("changed key did not create a separate copy", err)
	}
	copied, _ := Credentials(p.Items[0].Payload)
	if len(copied) != 2 || Text(Obj(copied[0])["keyValue"]) != "private-key" {
		t.Fatal("passkeys lost")
	}
}
func TestAttachmentsCompareBytesAndMultiplicity(t *testing.T) {
	source, dest := testItem("source", "secret", ""), testItem("dest", "secret", "")
	source["attachments"] = []any{attach("a", "same.bin", []byte("first")), attach("b", "same.bin", []byte("first")), attach("c", "same.bin", []byte("other"))}
	dest["attachments"] = []any{attach("different-id", "same.bin", []byte("first"))}
	p, err := BuildPlan(testVault(source), testVault(dest), 0)
	if err != nil || len(p.Items) != 0 || len(p.Attachments) != 2 {
		t.Fatalf("wrong transfers: %+v %v", p, err)
	}
	for _, tr := range p.Attachments {
		if tr.DestinationID != "dest" {
			t.Fatal("attachment parent not reused")
		}
	}
}
func TestFormatsAndMalformedData(t *testing.T) {
	cases := []Object{{"id": "note", "type": 2, "name": "Note", "notes": "secret note", "secureNote": Object{"type": 0}}, {"id": "card", "type": 3, "name": "Card", "card": Object{"number": "4111", "code": "123"}}, {"id": "identity", "type": 4, "name": "Identity", "identity": Object{"passportNumber": "private", "firstName": "Alice"}}}
	for _, item := range cases {
		p, err := BuildPlan(testVault(item), testVault(), 0)
		if err != nil || len(p.Items) != 1 {
			t.Fatal(err)
		}
		copied := Clone(p.Items[0].Payload)
		copied["id"] = "new-id"
		p, err = BuildPlan(testVault(item), testVault(copied), 0)
		if err != nil || len(p.Items) != 0 {
			t.Fatal("format not idempotent", err)
		}
	}
	bad := []Object{testItem("bad", "x", "missing"), {"id": "bad", "name": "Bad", "type": 99}, {"id": "bad", "name": "Bad", "type": 2, "secureNote": Object{"type": 1}}}
	invalid := testItem("bad", "x", "")
	Obj(invalid["login"])["fido2Credentials"] = []any{Object{"credentialId": "incomplete"}}
	bad = append(bad, invalid)
	for _, item := range bad {
		if _, err := BuildPlan(testVault(item), testVault(), 0); err == nil {
			t.Fatal("invalid item accepted")
		}
	}
}
func TestUnsafeNamesAndUnhashedAttachments(t *testing.T) {
	for _, name := range []string{"../secret", "/absolute", "..", ".", "a/b", "a\\b", ""} {
		if _, err := SafeFilename(name); err == nil {
			t.Fatal("unsafe filename accepted")
		}
	}
	item := testItem("source", "x", "")
	item["attachments"] = []any{Object{"id": "a", "fileName": "test"}}
	if _, err := BuildPlan(testVault(item), testVault(), 0); err == nil {
		t.Fatal("unhashed attachment accepted")
	}
}
func TestCredentialsNormalizeExportScalars(t *testing.T) {
	item := testItem("a", "x", "")
	key := testKey("key")
	key["counter"] = json.Number("7")
	key["discoverable"] = true
	Obj(item["login"])["fido2Credentials"] = []any{key}
	keys, err := Credentials(item)
	if err != nil || Obj(keys[0])["counter"] != "7" || Obj(keys[0])["discoverable"] != "true" {
		t.Fatal("incorrect credential normalization", err)
	}
}

func TestItemValidationDiagnosticsAndEmptyTitles(t *testing.T) {
	for _, tc := range []struct {
		name    string
		change  func(Object)
		message string
	}{
		{"missing ID", func(o Object) { delete(o, "id") }, "ID must be a nonempty string"},
		{"missing name", func(o Object) { delete(o, "name") }, "missing name field"},
		{"null name", func(o Object) { o["name"] = nil }, "name is null"},
		{"invalid name", func(o Object) { o["name"] = 123 }, "name must be a string"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			item := testItem("private-item-id", "private password", "")
			tc.change(item)
			err := Validate(testVault(item))
			if err == nil || !strings.Contains(err.Error(), "item 1 (") || !strings.Contains(err.Error(), "): "+tc.message) {
				t.Fatalf("unexpected diagnostic: %v", err)
			}
			if strings.Contains(err.Error(), "private password") {
				t.Fatal("password leaked in validation error")
			}
			if tc.name != "missing ID" && !strings.Contains(err.Error(), `id="private-item-id"`) {
				t.Fatal("item ID missing from diagnostic")
			}
		})
	}
	item := testItem("source", "secret", "")
	item["name"] = ""
	p, err := BuildPlan(testVault(item), testVault(), 0)
	if err != nil || len(p.Items) != 1 || p.Items[0].Payload["name"] != "" {
		t.Fatalf("empty title not preserved: %+v %v", p, err)
	}
	copied := Clone(p.Items[0].Payload)
	copied["id"] = "destination"
	p, err = BuildPlan(testVault(item), testVault(copied), 0)
	if err != nil || len(p.Items) != 0 {
		t.Fatalf("empty title not deduplicated: %+v %v", p, err)
	}
	if err := Validate(testVault(item, Clone(item))); err == nil || !strings.Contains(err.Error(), "duplicate ID; first used by item 1") {
		t.Fatalf("duplicate ID not diagnosed: %v", err)
	}
}

func TestInventoryErrorsIdentifyRecordAndField(t *testing.T) {
	for _, tc := range []struct {
		kind        int
		description string
	}{{6, "6 (bank account)"}, {99, "99 (unknown)"}} {
		item := testItem("item-id", "secret password", "")
		item["name"] = "Deployment key"
		item["type"] = tc.kind
		err := Validate(testVault(item))
		for _, fragment := range []string{`item 1 (name="Deployment key", id="item-id")`, "unsupported item type " + tc.description} {
			if err == nil || !strings.Contains(err.Error(), fragment) {
				t.Fatalf("missing %q in %v", fragment, err)
			}
		}
	}
	item := testItem("item-id", "secret password", "missing-folder-id")
	err := Validate(testVault(item))
	if err == nil || !strings.Contains(err.Error(), `folderId="missing-folder-id"`) {
		t.Fatalf("missing referenced folder ID: %v", err)
	}
	item["folderId"] = nil
	Obj(item["login"])["password"] = []any{"DO-NOT-LOG"}
	err = Validate(testVault(item))
	if err == nil || !strings.Contains(err.Error(), `field "password" must be a string or null`) || strings.Contains(err.Error(), "DO-NOT-LOG") {
		t.Fatalf("unsafe or unclear schema error: %v", err)
	}
	item = testItem("item-id", "secret password", "")
	key := testKey("credential-id")
	delete(key, "keyValue")
	Obj(item["login"])["fido2Credentials"] = []any{key}
	err = Validate(testVault(item))
	if err == nil || !strings.Contains(err.Error(), "login.fido2Credentials[0].keyValue") || strings.Contains(err.Error(), "secret password") {
		t.Fatalf("unsafe or unclear passkey error: %v", err)
	}
	item = testItem("item-id", "secret password", "")
	item["name"] = "Title\nwith newline"
	item["attachments"] = []any{Object{"id": "attachment-id", "fileName": "../private.key"}}
	err = Validate(testVault(item))
	if err == nil || !strings.Contains(err.Error(), `id="attachment-id"`) || !strings.Contains(err.Error(), `filename="../private.key"`) || strings.Contains(err.Error(), "\n") {
		t.Fatalf("unsafe or unclear attachment error: %v", err)
	}
}

func TestSSHKeysPreservedComparedAndValidated(t *testing.T) {
	item := Object{"id": "source", "type": 5, "name": "ed25519 key", "sshKey": Object{"privateKey": "-----BEGIN OPENSSH PRIVATE KEY-----\nfixture\n-----END OPENSSH PRIVATE KEY-----\n", "publicKey": "ssh-ed25519 fixture comment", "keyFingerprint": "SHA256:fixture"}}
	p, err := BuildPlan(testVault(item), testVault(), 0)
	if err != nil || len(p.Items) != 1 {
		t.Fatalf("SSH key not planned: %+v %v", p, err)
	}
	if canonical(p.Items[0].Payload["sshKey"]) != canonical(item["sshKey"]) {
		t.Fatal("SSH fields changed")
	}
	dest := Clone(p.Items[0].Payload)
	dest["id"] = "destination"
	p, err = BuildPlan(testVault(item), testVault(dest), 0)
	if err != nil || len(p.Items) != 0 {
		t.Fatalf("identical SSH key not deduplicated: %+v %v", p, err)
	}
	Obj(dest["sshKey"])["privateKey"] = "different private key"
	p, err = BuildPlan(testVault(item), testVault(dest), 0)
	if err != nil || len(p.Items) != 1 {
		t.Fatalf("changed SSH key not copied: %+v %v", p, err)
	}
	for _, value := range []any{nil, "", "  \n", 123} {
		bad := Clone(item)
		Obj(bad["sshKey"])["privateKey"] = value
		if err := Validate(testVault(bad)); err == nil || !strings.Contains(err.Error(), "privateKey") {
			t.Fatalf("invalid SSH key not diagnosed: %v", err)
		}
	}
}

func TestValidationAggregatesProblemsAndPlansExplainActions(t *testing.T) {
	a := testItem("bad-1", "secret", "")
	a["type"] = 6
	b := testItem("bad-2", "secret", "unknown-folder")
	b["type"] = 99
	err := Validate(testVault(a, b))
	for _, text := range []string{"bad-1", "bank account", "bad-2", "unknown-folder", "99 (unknown)"} {
		if err == nil || !strings.Contains(err.Error(), text) {
			t.Fatalf("missing %q in %v", text, err)
		}
	}
	source := testVault(testItem("source", "new secret", ""))
	dest := testVault(testItem("destination", "old secret", ""))
	p, err := BuildPlan(source, dest, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Actions) != 1 || p.Actions[0].SourceID != "source" || !strings.Contains(p.Actions[0].Reason, "preserved") {
		t.Fatalf("plan not explained: %+v", p.Actions)
	}
	data, _ := json.Marshal(p.Actions)
	if strings.Contains(string(data), "secret") {
		t.Fatal("plan exposes payload")
	}
}
