package vault

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type cacheDownload struct {
	Client
	Calls int
	Data  []byte
}

func (c *cacheDownload) Download(_ context.Context, _, _, path string) error {
	c.Calls++
	return os.WriteFile(path, c.Data, 0600)
}
func TestHashCacheInvalidationAndOnDemandBytes(t *testing.T) {
	root := t.TempDir()
	client := &cacheDownload{Data: []byte("private attachment bytes")}
	item := testItem("source", "password", "")
	item["revisionDate"] = "revision-1"
	item["attachments"] = []any{Object{"id": "file", "fileName": "file.bin", "size": "24"}}
	cache := &HashCache{Version: 1, Identity: "source-account", Entries: map[string]string{}}
	collect := func(v Vault, require bool) Files {
		t.Helper()
		files, err := CollectCached(context.Background(), v, client, root, cache, require)
		if err != nil {
			t.Fatal(err)
		}
		return files
	}
	collect(testVault(Clone(item)), false)
	if client.Calls != 1 {
		t.Fatal("first pass didn't fetch bytes")
	}
	v := testVault(Clone(item))
	files := collect(v, false)
	if client.Calls != 1 || len(files) != 0 {
		t.Fatal("unchanged revision fetched plaintext")
	}
	path, err := EnsureStaged(context.Background(), v, client, files, FileKey{"source", "file"}, root)
	if err != nil || path == "" || client.Calls != 2 {
		t.Fatalf("on-demand download failed: %v", err)
	}
	collect(testVault(Clone(item)), true)
	if client.Calls != 3 {
		t.Fatal("due backup reused hash without bytes")
	}
	item["revisionDate"] = "revision-2"
	collect(testVault(Clone(item)), false)
	if client.Calls != 4 {
		t.Fatal("revision change reused hash")
	}
	Obj(item["attachments"].([]any)[0])["fileName"] = "renamed.bin"
	collect(testVault(Clone(item)), false)
	if client.Calls != 5 {
		t.Fatal("metadata change reused hash")
	}
	delete(item, "revisionDate")
	collect(testVault(Clone(item)), false)
	collect(testVault(Clone(item)), false)
	if client.Calls != 7 || len(cache.Entries) != 0 {
		t.Fatal("missing revision was cached")
	}
	item["revisionDate"] = "revision-3"
	collect(testVault(Clone(item)), false)
	v = testVault(Clone(item))
	files = collect(v, false)
	client.Data = []byte("different bytes")
	if _, err := EnsureStaged(context.Background(), v, client, files, FileKey{"source", "file"}, root); err == nil || !strings.Contains(err.Error(), "bytes changed") {
		t.Fatalf("stale digest accepted: %v", err)
	}
	data, _ := json.Marshal(cache)
	if strings.Contains(string(data), "private attachment bytes") {
		t.Fatal("plaintext persisted")
	}
	file := filepath.Join(root, "cache.json")
	if err := os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	other, err := LoadHashCache(file, "different-account")
	if err != nil || len(other.Entries) != 0 {
		t.Fatal("account identity not checked")
	}
	if err := os.WriteFile(file, []byte("invalid JSON"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadHashCache(file, "source-account"); err == nil || !strings.Contains(err.Error(), file) {
		t.Fatal("invalid cache wasn't diagnosed")
	}
}
