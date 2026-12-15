package backup

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"syncwarden/internal/vault"
)

func exists(path string) bool { _, err := os.Lstat(path); return !os.IsNotExist(err) }
func Extract(v vault.Vault, directory string) error {
	files, err := StageAttachments(v, directory)
	if err != nil {
		return err
	}
	manifest := make([]map[string]string, 0, len(v.AttachmentData))
	for _, entry := range v.AttachmentData {
		key := vault.FileKey{ItemID: entry.ItemID, AttachmentID: entry.AttachmentID}
		relative, err := filepath.Rel(directory, files[key])
		if err != nil {
			return err
		}
		manifest = append(manifest, map[string]string{"itemId": entry.ItemID, "attachmentId": entry.AttachmentID, "path": filepath.ToSlash(relative)})
	}
	data, _ := json.MarshalIndent(manifest, "", "  ")
	return writeExclusive(filepath.Join(directory, "manifest.json"), data)
}

// StageAttachments validates the entire attachment bundle before staging any bytes.
func StageAttachments(v vault.Vault, directory string) (vault.Files, error) {
	if exists(directory) {
		return nil, errors.New("attachment recovery directory already exists")
	}
	metadata := map[vault.FileKey]vault.Object{}
	for _, item := range v.Items {
		attachments, err := vault.Attachments(item)
		if err != nil {
			return nil, err
		}
		for _, a := range attachments {
			key := vault.FileKey{ItemID: vault.Text(item["id"]), AttachmentID: vault.Text(a["id"])}
			if _, err := vault.SafeFilename(vault.Text(a["fileName"])); err != nil {
				return nil, err
			}
			if key.ItemID == "" || metadata[key] != nil {
				return nil, errors.New("ambiguous attachment metadata")
			}
			metadata[key] = a
		}
	}
	seen := map[vault.FileKey]bool{}
	for _, entry := range v.AttachmentData {
		key := vault.FileKey{ItemID: entry.ItemID, AttachmentID: entry.AttachmentID}
		a := metadata[key]
		hash := sha256.Sum256(entry.Data)
		if a == nil || seen[key] || vault.Text(a["sha256"]) != hex.EncodeToString(hash[:]) {
			return nil, errors.New("invalid attachment backup data or checksum")
		}
		seen[key] = true
	}
	if len(metadata) != len(seen) {
		return nil, errors.New("backup does not contain all attachment bytes")
	}
	if err := os.MkdirAll(filepath.Dir(directory), 0700); err != nil {
		return nil, err
	}
	if err := os.Mkdir(directory, 0700); err != nil {
		return nil, err
	}
	files := make(vault.Files, len(v.AttachmentData))
	for i, entry := range v.AttachmentData {
		a := metadata[vault.FileKey{ItemID: entry.ItemID, AttachmentID: entry.AttachmentID}]
		name := vault.Text(a["fileName"])
		relative := filepath.Join(fmt.Sprintf("attachment-%06d", i), name)
		path := filepath.Join(directory, relative)
		if err := os.Mkdir(filepath.Dir(path), 0700); err != nil {
			return nil, err
		}
		if err := writeExclusive(path, entry.Data); err != nil {
			return nil, err
		}
		files[vault.FileKey{ItemID: entry.ItemID, AttachmentID: entry.AttachmentID}] = path
	}
	return files, nil
}
func writeExclusive(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("create recovery output %q: %w", path, err)
	}
	defer f.Close()
	_, err = f.Write(data)
	return err
}
func Recover(path, password, output, attachments string) error {
	if output == "" || exists(output) {
		return errors.New("choose a new JSON output file")
	}
	if attachments != "" {
		out, err := filepath.Abs(output)
		if err != nil {
			return err
		}
		dir, err := filepath.Abs(attachments)
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(dir, out)
		if err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(os.PathSeparator)) {
			return errors.New("JSON output must be outside the attachment recovery directory")
		}
	}
	v, err := Read(path, password)
	if err != nil {
		return err
	}
	if attachments != "" {
		if err := Extract(v, attachments); err != nil {
			return err
		}
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(output), 0700); err != nil {
		return err
	}
	return writeExclusive(output, data)
}
