package vault

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"syncwarden/internal/storage"
)

type Client interface {
	Login(context.Context) error
	Snapshot(context.Context) (Vault, error)
	CreateFolder(context.Context, string) (string, error)
	CreateItems(context.Context, []Object) ([]Object, error)
	EditItems(context.Context, []ItemEdit) ([]EditResult, error)
	Download(context.Context, string, string, string) error
	Upload(context.Context, string, string) (Object, error)
	Close()
}
type CLI struct {
	account        storage.Account
	dir            string
	options        storage.Sync
	session        string
	recoveredLogin bool
}

func NewCLI(account storage.Account, dir string, options storage.Sync) *CLI {
	if options.CLITimeout <= 0 {
		options.CLITimeout = 120 * time.Second
	}
	if options.LoginAttempts < 1 {
		options.LoginAttempts = 3
	}
	return &CLI{account: account, dir: dir, options: options}
}
func (c *CLI) environment() []string {
	env := []string{}
	for _, value := range os.Environ() {
		if c.account.CACert != "" && strings.HasPrefix(value, "NODE_EXTRA_CA_CERTS=") {
			continue
		}
		if !strings.HasPrefix(value, "BW_") && !strings.HasPrefix(value, "BITWARDENCLI_") {
			env = append(env, value)
		}
	}
	if _, configured := os.LookupEnv("NODE_USE_SYSTEM_CA"); !configured {
		env = append(env, "NODE_USE_SYSTEM_CA=1")
	}
	if c.account.CACert != "" {
		env = append(env, "NODE_EXTRA_CA_CERTS="+c.account.CACert)
	}
	return append(env, "BW_CLIENTID="+c.account.ClientID, "BW_CLIENTSECRET="+c.account.ClientSecret, "BW_PASSWORD="+c.account.Password, "BW_SESSION="+c.session, "BITWARDENCLI_APPDATA_DIR="+c.dir, "BW_NOINTERACTION=true")
}
func (c *CLI) run(ctx context.Context, input []byte, args ...string) ([]byte, []byte, error) {
	call, cancel := context.WithTimeout(ctx, c.options.CLITimeout)
	defer cancel()
	cmd := exec.CommandContext(call, c.account.CLI, args...)
	cmd.Env = c.environment()
	cmd.Stdin = bytes.NewReader(input)
	var out, stderr bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil {
		operation := args[0]
		if len(args) > 1 && (operation == "list" || operation == "get" || operation == "create" || operation == "config") {
			operation += " " + args[1]
		}
		detail := strings.TrimSpace(stderr.String())
		if detail == "" {
			detail = strings.TrimSpace(out.String())
		}
		withOutput := func(cause error) error {
			if detail == "" {
				return cause
			}
			return fmt.Errorf("%w\n%s", cause, detail)
		}
		if ctx.Err() != nil {
			return out.Bytes(), stderr.Bytes(), withOutput(fmt.Errorf("Bitwarden %s canceled: %w", operation, ctx.Err()))
		}
		if call.Err() != nil {
			return out.Bytes(), stderr.Bytes(), withOutput(fmt.Errorf("Bitwarden %s timed out after %s: %w", operation, c.options.CLITimeout, call.Err()))
		}
		return out.Bytes(), stderr.Bytes(), withOutput(fmt.Errorf("Bitwarden CLI %q %s: %w", c.account.CLI, operation, err))
	}
	return out.Bytes(), stderr.Bytes(), nil
}

var cliVersion = regexp.MustCompile(`^(\d+)\.(\d+)\.(\d+)`)

// ParseCLIVersion extracts the version prefix from bw --version output.
func ParseCLIVersion(output string) string { return cliVersion.FindString(output) }

var transient = regexp.MustCompile(`(?i)premature close|fetch failed|fetcherror|econnreset|etimedout|esockettimedout|socket hang up|enotfound|eai_again|und_err|network`)
var errEmptyUnlock = errors.New("Bitwarden unlock returned an empty session")

func pause(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
func (c *CLI) Login(ctx context.Context) error {
	c.recoveredLogin = false
	if err := os.MkdirAll(c.dir, 0700); err != nil {
		return fmt.Errorf("create CLI state directory %q: %w", c.dir, err)
	}
	if err := c.resetLogin(ctx); err != nil {
		return err
	}
	delay := c.options.RetryDelay
	for attempt := 0; ; attempt++ {
		out, stderr, err := c.run(ctx, nil, "login", "--apikey")
		if err != nil && !transient.Match(append(out, stderr...)) {
			return err
		}
		reset := err == nil
		switch {
		case err == nil && len(bytes.TrimSpace(out)) != 0:
			err = c.unlock(ctx)
			if !errors.Is(err, errEmptyUnlock) {
				c.recoveredLogin = err == nil && attempt > 0
				return err
			}
		case err == nil:
			err = errors.New("Bitwarden API-key login exited without reporting success")
		}
		if attempt+1 >= c.options.LoginAttempts {
			return err
		}
		if reset {
			// An incomplete login or repeated empty unlock can leave the CLI
			// profile unusable. Reset it before signing in again.
			if err := c.resetLogin(ctx); err != nil {
				return err
			}
		}
		if err := pause(ctx, delay); err != nil {
			return err
		}
		if delay < time.Minute {
			delay = min(time.Minute, delay*2)
		}
	}
}

func (c *CLI) resetLogin(ctx context.Context) error {
	_, _, _ = c.run(ctx, nil, "logout")
	c.session = ""
	_, _, err := c.run(ctx, nil, "config", "server", c.account.Server)
	return err
}

func (c *CLI) unlock(ctx context.Context) error {
	// Some CLI invocations exit successfully without returning a session.
	// Try unlocking once more before asking the server for a new login.
	attempts := min(2, c.options.LoginAttempts)
	for attempt := 0; attempt < attempts; attempt++ {
		out, _, err := c.run(ctx, nil, "unlock", "--passwordenv", "BW_PASSWORD", "--raw")
		if err != nil {
			return err
		}
		if session := strings.TrimSpace(string(out)); session != "" {
			c.session = session
			_, _, err := c.run(ctx, nil, "sync")
			return err
		}
		if attempt+1 < attempts {
			if err := pause(ctx, c.options.RetryDelay); err != nil {
				return err
			}
		}
	}
	return errEmptyUnlock
}

// RecoveredLogin reports whether the latest API-key sign-in succeeded on a retry.
func (c *CLI) RecoveredLogin() bool { return c.recoveredLogin }
func (c *CLI) json(ctx context.Context, input []byte, target any, args ...string) error {
	out, _, err := c.run(ctx, input, args...)
	if err != nil {
		return err
	}
	if err := Decode(out, target); err != nil {
		operation := args[0]
		if len(args) > 1 {
			operation += " " + args[1]
		}
		return fmt.Errorf("Bitwarden %s: response was not valid JSON", operation)
	}
	return nil
}
func (c *CLI) Snapshot(ctx context.Context) (Vault, error) {
	v := Vault{Items: []Object{}, Folders: []Folder{}}
	var items []Object
	if err := c.json(ctx, nil, &items, "list", "items"); err != nil {
		return v, err
	}
	if items == nil {
		return v, errors.New("CLI item inventory must be an array")
	}
	var folders []Object
	if err := c.json(ctx, nil, &folders, "list", "folders"); err != nil {
		return v, err
	}
	if folders == nil {
		return v, errors.New("CLI folder inventory must be an array")
	}
	return snapshotInventory(items, folders)
}

func snapshotInventory(items, folders []Object) (Vault, error) {
	v := Vault{Items: []Object{}, Folders: []Folder{}}
	issues := []error{}
	for index, folder := range folders {
		label := DescribeRecord("folder", index+1, folder)
		// CLI versions use either a null or empty-string ID for "No Folder".
		// It represents folderId=null rather than an actual folder to copy.
		if id, exists := folder["id"]; exists && (id == nil || id == "") {
			continue
		}
		if Text(folder["id"]) == "" {
			issues = append(issues, fmt.Errorf("%s: ID must be a nonempty string", label))
			continue
		}
		if name, exists := folder["name"]; !exists {
			issues = append(issues, fmt.Errorf("%s: missing name field; check Bitwarden CLI compatibility", label))
			continue
		} else if name == nil {
			issues = append(issues, fmt.Errorf("%s: name is null; the Bitwarden CLI may have failed to decrypt it; check CLI version and compatibility", label))
			continue
		} else if _, ok := name.(string); !ok {
			issues = append(issues, fmt.Errorf("%s: name must be a string", label))
			continue
		}
		v.Folders = append(v.Folders, Folder{ID: Text(folder["id"]), Name: Text(folder["name"])})
	}
	for _, item := range items {
		if Personal(item) {
			v.Items = append(v.Items, item)
		}
	}
	return v, errors.Join(append(issues, Validate(v))...)
}

func (c *CLI) create(ctx context.Context, kind string, data Object) (Object, error) {
	payload, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	input := []byte(base64.StdEncoding.EncodeToString(payload) + "\n")
	var result Object
	if err := c.json(ctx, input, &result, "create", kind); err != nil {
		return nil, err
	}
	if err := CheckID(result); err != nil {
		return nil, err
	}
	return result, nil
}
func (c *CLI) CreateFolder(ctx context.Context, name string) (string, error) {
	result, err := c.create(ctx, "folder", Object{"name": name})
	return Text(result["id"]), err
}
func (c *CLI) CreateItem(ctx context.Context, item Object) (Object, error) {
	saved, err := c.CreateItems(ctx, []Object{item})
	if err != nil {
		return nil, err
	}
	return saved[0], nil
}

// CreateItems creates a batch, refreshes the vault once, and verifies each saved item.
// On verification failure it returns the verified prefix in input order.
func (c *CLI) CreateItems(ctx context.Context, items []Object) ([]Object, error) {
	if len(items) == 0 {
		return nil, nil
	}
	for _, item := range items {
		if _, err := Payload(item); err != nil {
			return nil, fmt.Errorf("prepare destination item %q: %w", Text(item["name"]), err)
		}
	}
	ids := make([]string, 0, len(items))
	for _, item := range items {
		result, err := c.create(ctx, "item", item)
		if err != nil {
			return nil, fmt.Errorf("create destination item %q after %d accepted writes: %w", Text(item["name"]), len(ids), err)
		}
		ids = append(ids, Text(result["id"]))
	}
	if _, _, err := c.run(ctx, nil, "sync"); err != nil {
		return nil, fmt.Errorf("refresh destination after %d accepted writes: %w", len(ids), err)
	}
	verified := make([]Object, 0, len(items))
	for i, id := range ids {
		saved, err := c.verifyCreatedItem(ctx, id, items[i])
		if err != nil {
			return verified, fmt.Errorf("verify destination item %q: %w", Text(items[i]["name"]), err)
		}
		verified = append(verified, saved)
	}
	return verified, nil
}

func (c *CLI) verifyCreatedItem(ctx context.Context, id string, item Object) (Object, error) {
	var saved Object
	if err := c.json(ctx, nil, &saved, "get", "item", id); err != nil {
		return nil, err
	}
	if Text(saved["id"]) != id {
		return nil, fmt.Errorf("item verification returned id=%s; expected id=%s", fieldValue(saved, "id"), id)
	}
	if err := VerifyItem(item, saved); err != nil {
		return nil, fmt.Errorf("destination item id=%s: %w", fieldValue(saved, "id"), err)
	}
	return saved, nil
}

// Version uses the same isolated profile and environment as vault operations.
func (c *CLI) Version(ctx context.Context) (string, error) {
	if err := os.MkdirAll(c.dir, 0700); err != nil {
		return "", err
	}
	data, _, err := c.run(ctx, nil, "--version")
	return strings.TrimSpace(string(data)), err
}

func (c *CLI) Download(ctx context.Context, itemID, attachmentID, path string) error {
	_, _, err := c.run(ctx, nil, "get", "attachment", attachmentID, "--itemid", itemID, "--output", path)
	if err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("attachment download did not produce a regular file")
	}
	if err := os.Chmod(path, 0600); err != nil {
		return errors.New("cannot protect downloaded attachment")
	}
	return nil
}
func (c *CLI) Upload(ctx context.Context, itemID, path string) (Object, error) {
	var result Object
	err := c.json(ctx, nil, &result, "create", "attachment", "--file", filepath.Clean(path), "--itemid", itemID)
	if err != nil {
		return nil, err
	}
	if Text(result["id"]) != itemID {
		return nil, fmt.Errorf("attachment upload returned parent id=%s; expected item id=%q; inspect destination before retrying", fieldValue(result, "id"), itemID)
	}
	return result, nil
}
func (c *CLI) Close() {
	if c.session != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, _, _ = c.run(ctx, nil, "logout")
		c.session = ""
	}
}
