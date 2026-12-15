package vault

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

type FileKey struct{ ItemID, AttachmentID string }
type Files map[FileKey]string

func SafeFilename(name string) (string, error) {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\\x00") {
		return "", errors.New("attachment filename cannot be represented safely")
	}
	return name, nil
}
func FileDigest(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open staged attachment %q: %w", path, err)
	}
	defer f.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, f); err != nil {
		return "", fmt.Errorf("hash staged attachment %q: %w", path, err)
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}
func Collect(ctx context.Context, v Vault, client Client, directory string) (Files, error) {
	files := Files{}
	if err := os.MkdirAll(directory, 0700); err != nil {
		return nil, fmt.Errorf("create attachment staging directory %q: %w", directory, err)
	}
	for itemIndex, item := range v.Items {
		if !Personal(item) {
			continue
		}
		attachments, err := Attachments(item)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", DescribeRecord("item", itemIndex+1, item), err)
		}
		for _, a := range attachments {
			wrap := func(err error) error {
				return fmt.Errorf("%s, attachment (filename=%q, id=%q): %w", DescribeRecord("item", itemIndex+1, item), Text(a["fileName"]), Text(a["id"]), err)
			}
			dir, err := os.MkdirTemp(directory, "file-")
			if err != nil {
				return nil, wrap(fmt.Errorf("create staging file: %w", err))
			}
			path := filepath.Join(dir, Text(a["fileName"]))
			if err := client.Download(ctx, Text(item["id"]), Text(a["id"]), path); err != nil {
				return nil, wrap(err)
			}
			info, err := os.Lstat(path)
			if err != nil || !info.Mode().IsRegular() {
				return nil, wrap(errors.New("attachment download is missing or invalid"))
			}
			if err := os.Chmod(path, 0600); err != nil {
				return nil, wrap(err)
			}
			hash, err := FileDigest(path)
			if err != nil {
				return nil, wrap(err)
			}
			a["sha256"] = hash
			files[FileKey{Text(item["id"]), Text(a["id"])}] = path
		}
	}
	return files, nil
}
func Bundle(v Vault, files Files) (Vault, error) {
	data := []AttachmentData{}
	for itemIndex, item := range v.Items {
		attachments, err := Attachments(item)
		if err != nil {
			return v, fmt.Errorf("%s: %w", DescribeRecord("item", itemIndex+1, item), err)
		}
		for _, a := range attachments {
			key := FileKey{Text(item["id"]), Text(a["id"])}
			path, ok := files[key]
			if !ok {
				return v, fmt.Errorf("%s, attachment (filename=%q, id=%q): missing staged bytes for backup", DescribeRecord("item", itemIndex+1, item), Text(a["fileName"]), key.AttachmentID)
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return v, fmt.Errorf("%s, attachment (filename=%q, id=%q): read backup bytes: %w", DescribeRecord("item", itemIndex+1, item), Text(a["fileName"]), key.AttachmentID, err)
			}
			data = append(data, AttachmentData{key.ItemID, key.AttachmentID, raw})
		}
	}
	v.AttachmentData = data
	return v, nil
}
