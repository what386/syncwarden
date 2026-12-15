package vault

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

type HashCache struct {
	Version  int               `json:"version"`
	Identity string            `json:"identity"`
	Entries  map[string]string `json:"entries"`
}

func LoadHashCache(path, identity string) (*HashCache, error) {
	c := &HashCache{Version: 1, Identity: identity, Entries: map[string]string{}}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return c, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read attachment hash cache %q: %w", path, err)
	}
	var saved HashCache
	if err := json.Unmarshal(data, &saved); err != nil {
		return nil, fmt.Errorf("invalid attachment hash cache %q: %w; remove it to rebuild", path, err)
	}
	if saved.Version == 1 && saved.Identity == identity && saved.Entries != nil {
		return &saved, nil
	}
	return c, nil
}
func cacheKey(item, attachment Object) string {
	// Missing revisions cannot prove that cached bytes are still current.
	if Text(item["revisionDate"]) == "" {
		return ""
	}
	data, _ := json.Marshal([]any{item["id"], item["revisionDate"], attachment["id"], attachment["fileName"], attachment["size"], attachment["sizeName"]})
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
func validDigest(value string) bool {
	raw, err := hex.DecodeString(value)
	return err == nil && len(raw) == sha256.Size
}

// CollectCached avoids plaintext retention; only digests of unchanged revisions persist.
func CollectCached(ctx context.Context, v Vault, client Client, directory string, cache *HashCache, requireBytes bool) (Files, error) {
	files := Files{}
	live := map[string]string{}
	for i, item := range v.Items {
		attachments, err := Attachments(item)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", DescribeRecord("item", i+1, item), err)
		}
		for _, a := range attachments {
			key := cacheKey(item, a)
			digest := cache.Entries[key]
			if requireBytes || key == "" || !validDigest(digest) {
				// Ignore a previous digest when capturing fresh bytes; the run has a new inventory.
				delete(a, "sha256")
				_, err := EnsureStaged(ctx, v, client, files, FileKey{Text(item["id"]), Text(a["id"])}, directory)
				if err != nil {
					return nil, err
				}
				digest = Text(a["sha256"])
			} else {
				a["sha256"] = digest
			}
			if key != "" {
				live[key] = digest
			}
		}
	}
	cache.Entries = live
	return files, nil
}

// EnsureStaged downloads a cached attachment only if its bytes are actually needed.
func EnsureStaged(ctx context.Context, v Vault, client Client, files Files, key FileKey, directory string) (string, error) {
	if path := files[key]; path != "" {
		return path, nil
	}
	for i, item := range v.Items {
		if Text(item["id"]) != key.ItemID {
			continue
		}
		attachments, err := Attachments(item)
		if err != nil {
			return "", err
		}
		for _, a := range attachments {
			if Text(a["id"]) != key.AttachmentID {
				continue
			}
			label := fmt.Sprintf("%s, attachment (filename=%q, id=%q)", DescribeRecord("item", i+1, item), Text(a["fileName"]), key.AttachmentID)
			if err := os.MkdirAll(directory, 0700); err != nil {
				return "", fmt.Errorf("%s: %w", label, err)
			}
			dir, err := os.MkdirTemp(directory, "file-")
			if err != nil {
				return "", err
			}
			path := filepath.Join(dir, Text(a["fileName"]))
			if err := client.Download(ctx, key.ItemID, key.AttachmentID, path); err != nil {
				return "", fmt.Errorf("%s: %w", label, err)
			}
			info, err := os.Lstat(path)
			if err != nil {
				return "", fmt.Errorf("%s: %w", label, err)
			}
			if !info.Mode().IsRegular() {
				return "", fmt.Errorf("%s: download is not a regular file", label)
			}
			if err := os.Chmod(path, 0600); err != nil {
				return "", err
			}
			digest, err := FileDigest(path)
			if err != nil {
				return "", err
			}
			if expected := Text(a["sha256"]); expected != "" && expected != digest {
				return "", fmt.Errorf("%s: bytes changed since the cached revision; rerun after refreshing the inventory", label)
			}
			a["sha256"] = digest
			files[key] = path
			return path, nil
		}
	}
	return "", fmt.Errorf("attachment item ID=%q attachment ID=%q not found in inventory", key.ItemID, key.AttachmentID)
}
