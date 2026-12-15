package vault

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"
)

// TrashClient exposes personal Trash separately from active inventory.
type TrashClient interface {
	ListTrash(context.Context, bool) (map[string]bool, error)
	MoveToTrash(context.Context, []Object) ([]string, error)
}

func (c *CLI) ListTrash(ctx context.Context, refresh bool) (map[string]bool, error) {
	if refresh {
		if _, _, err := c.run(ctx, nil, "sync", "--force"); err != nil {
			return nil, err
		}
	}
	var items []Object
	if err := c.json(ctx, nil, &items, "list", "items", "--trash"); err != nil {
		return nil, err
	}
	if items == nil {
		return nil, errors.New("CLI Trash inventory must be an array")
	}
	ids := make(map[string]bool)
	for _, item := range items {
		if item["organizationId"] != nil {
			continue
		}
		id := Text(item["id"])
		deleted, err := time.Parse(time.RFC3339Nano, Text(item["deletedDate"]))
		if id == "" || err != nil || deleted.IsZero() || ids[id] {
			return nil, errors.New("CLI Trash inventory contains an invalid item")
		}
		ids[id] = true
	}
	return ids, nil
}

func (c *CLI) MoveToTrash(ctx context.Context, items []Object) ([]string, error) {
	if len(items) == 0 {
		return nil, nil
	}
	if _, _, err := c.run(ctx, nil, "sync", "--force"); err != nil {
		return nil, err
	}
	// Recheck every target before issuing any writes to this vault.
	for _, before := range items {
		id := Text(before["id"])
		var current Object
		if err := c.json(ctx, nil, &current, "get", "item", id); err != nil {
			return nil, fmt.Errorf("check deletion target %q: %w", id, err)
		}
		revision := Text(current["revisionDate"])
		if _, err := time.Parse(time.RFC3339Nano, revision); err != nil ||
			revision != Text(before["revisionDate"]) || Text(current["id"]) != id ||
			!Personal(current) || Text(current["archivedDate"]) != "" || VerifyItem(before, current) != nil ||
			!slices.Equal(attachmentIDs(before), attachmentIDs(current)) {
			return nil, errors.New("a deletion target changed; check the vault before retrying")
		}
	}
	attempted := make([]string, 0, len(items))
	var writeErr error
	for _, before := range items {
		id := Text(before["id"])
		attempted = append(attempted, id)
		if _, _, err := c.run(ctx, nil, "delete", "item", id); err != nil {
			writeErr = fmt.Errorf("move item %q to Trash: %w", id, err)
			break
		}
	}
	trash, err := c.ListTrash(ctx, true)
	if err != nil {
		return nil, errors.Join(writeErr, err)
	}
	confirmed := make([]string, 0, len(attempted))
	for _, id := range attempted {
		if trash[id] {
			confirmed = append(confirmed, id)
		}
	}
	if writeErr == nil && len(confirmed) != len(attempted) {
		writeErr = errors.New("could not confirm all moved items in Trash")
	}
	return confirmed, writeErr
}
