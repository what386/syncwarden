package syncing

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"strconv"

	"syncwarden/internal/storage"
	"syncwarden/internal/vault"
)

func EndpointRoles(cfg storage.Config) []string {
	roles := make([]string, len(cfg.Endpoints))
	for i, endpoint := range cfg.Endpoints {
		data, _ := json.Marshal([2]string{endpoint.Server, endpoint.ClientID})
		digest := sha256.Sum256(data)
		roles[i] = "endpoint-" + hex.EncodeToString(digest[:16])
	}
	return roles
}

type itemOrigin struct {
	endpoint int
	id       string
}

type endpointPlan struct {
	plan    vault.Plan
	origins map[string]itemOrigin
	updates []itemUpdate
}

// combineSources combines the original inventories for one receiver. Local vault
// IDs are namespaced until planning completes, while attachment reads still use
// the original vault and item IDs.
func combineSources(snapshots []vault.Vault, receiver int) (vault.Vault, map[string]itemOrigin) {
	combined := vault.Vault{Items: []vault.Object{}, Folders: []vault.Folder{}}
	origins := make(map[string]itemOrigin)
	for i, snapshot := range snapshots {
		if i == receiver {
			continue
		}
		prefix := strconv.Itoa(i) + ":"
		for _, folder := range snapshot.Folders {
			folder.ID = prefix + folder.ID
			combined.Folders = append(combined.Folders, folder)
		}
		for _, original := range snapshot.Items {
			if !vault.Personal(original) {
				continue
			}
			item := maps.Clone(original)
			id := vault.Text(item["id"])
			item["id"] = prefix + id
			if folder := vault.Text(item["folderId"]); folder != "" {
				item["folderId"] = prefix + folder
			}
			origins[prefix+id] = itemOrigin{i, id}
			combined.Items = append(combined.Items, item)
		}
	}
	return combined, origins
}
