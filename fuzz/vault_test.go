package fuzz

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"syncwarden/internal/vault"
)

func emptyVault() vault.Vault {
	return vault.Vault{Items: []vault.Object{}, Folders: []vault.Folder{}}
}

func jsonBytes(t testing.TB, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func fixtureLogin(id, password, keyMaterial string) vault.Object {
	keys := []any{}
	for _, id := range []string{"credential-a", "credential-b"} {
		keys = append(keys, vault.Object{
			"credentialId": id, "keyType": "public-key", "keyAlgorithm": "ECDSA", "keyCurve": "P-256",
			"keyValue": keyMaterial, "rpId": "example.invalid", "counter": "0", "discoverable": true,
			"creationDate": "2025-01-01T00:00:00Z",
		})
	}
	return vault.Object{
		"id": id, "type": 1, "name": "Fixture login",
		"login": vault.Object{
			"username": "fixture", "password": password, "totp": "synthetic-totp",
			"uris": []any{vault.Object{"uri": "https://example.invalid"}}, "fido2Credentials": keys,
		},
	}
}

func fixtureAttachment(id, name string, contents []byte) vault.Object {
	sum := sha256.Sum256(contents)
	return vault.Object{"id": id, "fileName": name, "sha256": hex.EncodeToString(sum[:])}
}

func FuzzVaultPlan(f *testing.F) {
	source := emptyVault()
	source.Folders = []vault.Folder{{ID: "source-folder", Name: "Work"}}
	login := fixtureLogin("source-login", "synthetic password", "synthetic passkey")
	login["folderId"] = "source-folder"
	login["attachments"] = []any{fixtureAttachment("attachment-a", "fixture.bin", []byte{0, 1, 255})}
	source.Items = []vault.Object{
		login,
		{"id": "note", "type": 2, "name": "Fixture note", "notes": "line one\nline two", "secureNote": vault.Object{"type": 0}},
		{"id": "card", "type": 3, "name": "Fixture card", "card": vault.Object{"number": "4111111111111111", "code": "123"}},
		{"id": "identity", "type": 4, "name": "Fixture identity", "identity": vault.Object{"firstName": "Élodie", "email": "fixture@example.invalid"}},
		{"id": "ssh", "type": 5, "name": "Fixture SSH key", "sshKey": vault.Object{"privateKey": "synthetic private key", "publicKey": "synthetic public key"}},
		{"id": "organization-item", "name": "Organization fixture", "organizationId": "organization"},
		{"id": "trashed-item", "name": "Trashed fixture", "deletedDate": "2025-01-01T00:00:00Z"},
	}
	destination := emptyVault()
	destination.Items = []vault.Object{fixtureLogin("destination-login", "different password", "synthetic passkey")}
	empty := jsonBytes(f, emptyVault())
	f.Add(jsonBytes(f, source), jsonBytes(f, destination), uint8(0))
	f.Add(jsonBytes(f, source), jsonBytes(f, source), uint8(1))
	f.Add(empty, empty, uint8(0))
	f.Add([]byte(`{"items":[{"id":"a","type":2,"name":"note","notes":"fixture","secureNote":{"type":0}}],"folders":[]}`), empty, uint8(0))
	f.Add(empty, []byte(`{"items":[{"id":"b","type":1,"name":"login","login":{"password":"fixture"}}],"folders":[]}`), uint8(0))
	f.Add([]byte(`{"items":[null],"folders":[]}`), empty, uint8(0))
	f.Add([]byte(`{"encrypted":true,"items":[],"folders":[]}`), empty, uint8(0))

	f.Fuzz(func(t *testing.T, sourceJSON, destinationJSON []byte, limit uint8) {
		if len(sourceJSON)+len(destinationJSON) > 32<<10 {
			return
		}
		var source, destination vault.Vault
		if vault.Decode(sourceJSON, &source) != nil || vault.Decode(destinationJSON, &destination) != nil {
			return
		}

		beforeSource, beforeDestination := jsonBytes(t, source), jsonBytes(t, destination)
		sourceErr, destinationErr := vault.Validate(source), vault.Validate(destination)
		plan, err := vault.BuildPlan(source, destination, int(limit))
		if !bytes.Equal(beforeSource, jsonBytes(t, source)) || !bytes.Equal(beforeDestination, jsonBytes(t, destination)) {
			t.Fatal("planning mutated a vault inventory")
		}
		if sourceErr != nil || destinationErr != nil {
			if err == nil || len(plan.Actions) != 0 {
				t.Fatal("planning accepted changes for an invalid inventory")
			}
			return
		}
		if err != nil {
			// The planner also requires attachment hashes, which validation
			// cannot require before sync has downloaded the files.
			return
		}

		repeated, err := vault.BuildPlan(source, destination, int(limit))
		if err != nil || !reflect.DeepEqual(plan, repeated) {
			t.Fatal("planning changed for the same inventories")
		}
		byID := make(map[string]vault.Object, len(source.Items))
		for _, item := range source.Items {
			if vault.Personal(item) {
				byID[vault.Text(item["id"])] = item
			}
		}
		for _, addition := range plan.Items {
			item := byID[addition.SourceID]
			if item == nil || addition.Payload["id"] != nil {
				t.Fatal("planned a non-personal item or reused a source ID")
			}
			copied := vault.Clone(addition.Payload)
			copied["folderId"] = item["folderId"]
			if err := vault.VerifyItem(item, copied); err != nil {
				t.Fatal("planned payload did not preserve the source fields")
			}
		}
		if identical, err := vault.BuildPlan(source, source, 0); err != nil || len(identical.Actions) != 0 {
			t.Fatal("identical vaults generated changes")
		}
	})
}

func FuzzVaultLogin(f *testing.F) {
	f.Add("synthetic password", "replacement", "synthetic key", uint64(17))
	f.Add("", "", "synthetic key", ^uint64(0))
	f.Add("line\n\x00étage", "line\n\x00étage", "clé", uint64(0))

	f.Fuzz(func(t *testing.T, password, replacement, keyMaterial string, counter uint64) {
		if len(password)+len(replacement)+len(keyMaterial) > 8<<10 {
			return
		}
		password = strings.ToValidUTF8(password, "�")
		replacement = strings.ToValidUTF8(replacement, "�")
		keyMaterial = strings.ToValidUTF8(keyMaterial, "�")
		if keyMaterial == "" {
			return
		}
		source, destination := emptyVault(), emptyVault()
		source.Items = []vault.Object{fixtureLogin("source", password, keyMaterial)}
		target := fixtureLogin("destination", password, keyMaterial)
		destination.Items = []vault.Object{target}

		login := vault.Obj(target["login"])
		keys := login["fido2Credentials"].([]any)
		slices.Reverse(keys)
		for _, key := range keys {
			// Large counters are exported as strings by Bitwarden.
			vault.Obj(key)["counter"] = strconv.FormatUint(counter, 10)
			vault.Obj(key)["creationDate"] = "2026-01-01T00:00:00Z"
		}
		plan, err := vault.BuildPlan(source, destination, 0)
		if err != nil || len(plan.Actions) != 0 {
			t.Fatal("passkey order, sign counter, or creation time changed the plan")
		}

		changedKey := vault.Obj(keys[0])
		changedKey["keyValue"] = keyMaterial + "changed"
		plan, err = vault.BuildPlan(source, destination, 0)
		if err != nil || len(plan.Items) != 1 {
			t.Fatal("changed passkey material did not produce a separate copy")
		}
		changedKey["keyValue"] = keyMaterial
		login["password"] = replacement
		plan, err = vault.BuildPlan(source, destination, 0)
		if err != nil {
			t.Fatal(err)
		}
		if password == replacement {
			if len(plan.Items) != 0 {
				t.Fatal("identical passwords produced a copy")
			}
			return
		}
		if len(plan.Items) != 1 {
			t.Fatal("a changed password did not produce a separate copy")
		}
		copiedLogin := vault.Obj(plan.Items[0].Payload["login"])
		if copiedLogin["password"] != password || login["password"] != replacement {
			t.Fatal("the plan changed a password")
		}
		copiedKeys, err := vault.Credentials(plan.Items[0].Payload)
		if err != nil || len(copiedKeys) != 2 {
			t.Fatal("the planned item lost passkeys")
		}
		for _, key := range copiedKeys {
			if vault.Obj(key)["keyValue"] != keyMaterial {
				t.Fatal("the planned item changed passkey material")
			}
		}
	})
}
