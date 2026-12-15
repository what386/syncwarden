package vault

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

type ItemEdit struct {
	Before, Payload Object
}

type EditResult struct {
	Item     Object
	Conflict string
}

func (c *CLI) EditItems(ctx context.Context, edits []ItemEdit) ([]EditResult, error) {
	if len(edits) == 0 {
		return nil, nil
	}
	// Vaultwarden accepts timestamps within a short grace interval. Let the
	// original snapshot age before refreshing and submitting guarded edits.
	if err := pause(ctx, 2*time.Second); err != nil {
		return nil, err
	}
	if _, _, err := c.run(ctx, nil, "sync", "--force"); err != nil {
		return nil, err
	}
	results := make([]EditResult, len(edits))
	pending := make(map[int]Object)
	var writeErr error
	for i, edit := range edits {
		request, conflict, err := c.editRequest(ctx, edit)
		if err != nil {
			writeErr = err
			break
		}
		if conflict != "" {
			results[i].Conflict = conflict
			continue
		}
		pending[i] = request
	}
	if len(pending) == 0 {
		return results, writeErr
	}
	if _, _, err := c.run(ctx, nil, "sync", "--force"); err != nil {
		return results, errors.Join(writeErr, err)
	}
	for i, request := range pending {
		id := Text(edits[i].Before["id"])
		saved, err := c.verifyCreatedItem(ctx, id, request)
		if err != nil || !slices.Equal(attachmentIDs(request), attachmentIDs(saved)) {
			results[i].Conflict = "The destination could not be verified after the edit."
			continue
		}
		results[i].Item = saved
	}
	return results, writeErr
}

func (c *CLI) editRequest(ctx context.Context, edit ItemEdit) (Object, string, error) {
	id := Text(edit.Before["id"])
	var current Object
	if err := c.json(ctx, nil, &current, "get", "item", id); err != nil {
		return nil, "The destination item could not be read again.", nil
	}
	revision := Text(current["revisionDate"])
	if _, err := time.Parse(time.RFC3339Nano, revision); err != nil ||
		revision != Text(edit.Before["revisionDate"]) || Text(current["id"]) != id ||
		!Personal(current) || Text(current["archivedDate"]) != "" || VerifyItem(edit.Before, current) != nil {
		return nil, "The destination changed or cannot be safely edited.", nil
	}
	currentType, _ := Integer(current["type"])
	editType, _ := Integer(edit.Payload["type"])
	if currentType != editType {
		return nil, "Linked item types differ. Resolve this change directly in the vaults.", nil
	}
	request := Clone(current)
	for _, key := range []string{"type", "name", "notes", "favorite", "reprompt", "fields", "login", "secureNote", "card", "identity", "sshKey"} {
		delete(request, key)
	}
	maps.Copy(request, edit.Payload)
	if login := Obj(request["login"]); login != nil {
		// Keep the destination's passkey counters and creation metadata.
		login["fido2Credentials"] = Obj(current["login"])["fido2Credentials"]
	}
	data, err := json.Marshal(request)
	if err != nil {
		return nil, "", err
	}
	var result Object
	if err := c.json(ctx, []byte(base64.StdEncoding.EncodeToString(data)+"\n"), &result, "edit", "item", id); err != nil {
		detail := strings.ToLower(err.Error())
		if strings.Contains(detail, "out of date") || strings.Contains(detail, "revision conflict") {
			return nil, "The server rejected an out-of-date edit.", nil
		}
		return nil, "", fmt.Errorf("edit destination item: %w", err)
	}
	return request, "", nil
}

func attachmentIDs(item Object) []string {
	attachments, _ := Attachments(item)
	ids := make([]string, 0, len(attachments))
	for _, attachment := range attachments {
		ids = append(ids, Text(attachment["id"]))
	}
	slices.Sort(ids)
	return ids
}
