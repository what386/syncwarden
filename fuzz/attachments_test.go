package fuzz

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"syncwarden/internal/backup"
	"syncwarden/internal/vault"
)

func FuzzVaultAttachmentPlan(f *testing.F) {
	f.Add("duplicate.bin", []byte{0, 255}, []byte{1}, uint8(1))
	f.Add("同名.txt", []byte("same"), []byte("same"), uint8(7))
	f.Add("../fixture.bin", []byte{0}, []byte{}, uint8(0))

	f.Fuzz(func(t *testing.T, filename string, first, second []byte, mask uint8) {
		if len(filename)+len(first)+len(second) > 8<<10 {
			return
		}
		filename = strings.ToValidUTF8(filename, "�")
		source, destination := emptyVault(), emptyVault()
		note := vault.Object{"id": "source", "type": 2, "name": "Fixture", "secureNote": vault.Object{"type": 0}}
		target := vault.Clone(note)
		target["id"] = "destination"
		var sourceFiles, destinationFiles []any
		sourceBytes := [][]byte{first, first, second}
		missing := make(map[string]int)
		for i, data := range sourceBytes {
			id := strconv.Itoa(i)
			sourceFiles = append(sourceFiles, fixtureAttachment(id, filename, data))
			missing[string(data)]++
			if mask&(1<<i) != 0 {
				destinationFiles = append(destinationFiles, fixtureAttachment("dest-"+id, filename, data))
				missing[string(data)]--
			}
		}
		note["attachments"] = sourceFiles
		target["attachments"] = destinationFiles
		source.Items, destination.Items = []vault.Object{note}, []vault.Object{target}

		plan, err := vault.BuildPlan(source, destination, 0)
		if _, unsafe := vault.SafeFilename(filename); unsafe != nil {
			if err == nil || len(plan.Actions) != 0 {
				t.Fatal("planned a transfer with an unsafe attachment filename")
			}
			return
		}
		if err != nil || len(plan.Items) != 0 {
			t.Fatal("attachment changes should reuse the destination item")
		}
		seen := map[int]bool{}
		for _, transfer := range plan.Attachments {
			index, err := strconv.Atoi(transfer.AttachmentID)
			if err != nil || index < 0 || index >= len(sourceBytes) || seen[index] {
				t.Fatal("planned an unknown or repeated attachment ID")
			}
			if transfer.SourceID != "source" || transfer.DestinationID != "destination" ||
				transfer.NewItemIndex != -1 || transfer.Filename != filename {
				t.Fatal("planned a transfer to the wrong attachment parent")
			}
			seen[index] = true
			missing[string(sourceBytes[index])]--
		}
		for _, count := range missing {
			if count != 0 {
				t.Fatal("plan did not preserve attachment content and multiplicity")
			}
		}
	})
}

func FuzzVaultAttachmentRecovery(f *testing.F) {
	f.Add("fixture.bin", []byte{0, 1, 255}, uint8(0))
	f.Add("é.txt", []byte{}, uint8(0))
	f.Add("../fixture.bin", []byte{1}, uint8(0))
	for mode := uint8(1); mode <= 4; mode++ {
		f.Add("fixture.bin", []byte("synthetic contents"), mode)
	}

	f.Fuzz(func(t *testing.T, filename string, contents []byte, mode uint8) {
		if len(filename) > 200 || len(contents) > 8<<10 {
			return
		}
		filename = strings.ToValidUTF8(filename, "�")
		if len(filename) > 200 {
			return
		}
		inventory := emptyVault()
		inventory.Items = []vault.Object{{
			"id": "item", "type": 2, "name": "Fixture", "secureNote": vault.Object{"type": 0},
			"attachments": []any{fixtureAttachment("attachment", filename, contents)},
		}}
		entry := vault.AttachmentData{ItemID: "item", AttachmentID: "attachment", Data: contents}
		inventory.AttachmentData = []vault.AttachmentData{entry}

		mode %= 5
		switch mode {
		case 1:
			inventory.AttachmentData = nil
		case 2:
			inventory.AttachmentData = append(inventory.AttachmentData, entry)
		case 3:
			inventory.AttachmentData[0].AttachmentID = "unknown"
		case 4:
			inventory.AttachmentData[0].Data = append(bytes.Clone(contents), 1)
		}

		directory := filepath.Join(t.TempDir(), "restore")
		err := backup.Extract(inventory, directory)
		if _, unsafe := vault.SafeFilename(filename); unsafe != nil || mode != 0 {
			if err == nil {
				t.Fatal("recovery accepted invalid attachment contents or metadata")
			}
			if _, err := os.Stat(directory); !os.IsNotExist(err) {
				t.Fatal("invalid attachment bundle left recovery output")
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(filepath.Join(directory, "manifest.json"))
		if err != nil {
			t.Fatal(err)
		}
		var manifest []struct {
			ItemID       string `json:"itemId"`
			AttachmentID string `json:"attachmentId"`
			Path         string `json:"path"`
		}
		if err := json.Unmarshal(data, &manifest); err != nil || len(manifest) != 1 {
			t.Fatal("recovery did not write one attachment manifest entry")
		}
		file := manifest[0]
		path := filepath.FromSlash(file.Path)
		if file.ItemID != entry.ItemID || file.AttachmentID != entry.AttachmentID ||
			!filepath.IsLocal(path) || filepath.Base(path) != filename {
			t.Fatal("recovery changed the attachment identity or used an unsafe path")
		}
		recovered, err := os.ReadFile(filepath.Join(directory, path))
		if err != nil || !bytes.Equal(contents, recovered) {
			t.Fatal("recovery changed the attachment bytes")
		}
	})
}
