// Package command exposes the one-shot, watcher, and backup recovery commands.
package command

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"strings"

	"syncwarden/internal/backup"
	"syncwarden/internal/services"
	"syncwarden/internal/storage"
	"syncwarden/internal/syncing"
	"syncwarden/internal/version"
	"syncwarden/internal/webui"
)

const defaultConfigPath = "config/settings.json"

const help = `Usage: syncwarden [--config ` + defaultConfigPath + `] <command>
       syncwarden --version

Commands:
  web                      Start the web interface and manage the watcher
  sync [--dry-run] [--json]  Sync vaults or preview planned changes
  run [--dry-run] [--json]   Watch endpoint revisions (60-second default) and capture due backups
  doctor [--json]           Check endpoints, CLI compatibility, TLS, and inventories
  decrypt-backup PATH --output FILE [--attachments-dir DIR]

Config defaults to ` + defaultConfigPath + `. Edit propagation is off by default.
`

func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	file := defaultConfigPath
	for len(args) > 0 {
		if args[0] == "--version" {
			fmt.Fprintln(stdout, version.String())
			return 0
		}
		if args[0] == "--help" || args[0] == "-h" {
			fmt.Fprint(stdout, help)
			return 0
		}
		if args[0] == "--config" {
			if len(args) < 2 {
				fmt.Fprintln(stderr, "--config requires a path")
				return 2
			}
			file = args[1]
			args = args[2:]
			continue
		}
		if strings.HasPrefix(args[0], "--config=") {
			file = strings.TrimPrefix(args[0], "--config=")
			args = args[1:]
			continue
		}
		break
	}
	if len(args) == 0 {
		fmt.Fprint(stderr, help)
		return 2
	}
	name := args[0]
	args = args[1:]
	dry, jsonOutput := false, false
	output, attachments, path := "", "", ""
	fail := func(err error) int { fmt.Fprintln(stderr, "ERROR:", err); return 1 }
	for len(args) > 0 {
		arg := args[0]
		args = args[1:]
		switch arg {
		case "--json":
			if name != "sync" && name != "run" && name != "doctor" {
				return fail(errors.New("--json applies to sync, run, or doctor"))
			}
			jsonOutput = true
		case "-h", "--help":
			fmt.Fprint(stdout, help)
			return 0
		case "--dry-run":
			if name != "sync" && name != "run" {
				return fail(errors.New("--dry-run only applies to sync or run"))
			}
			dry = true
		case "--output", "--attachments-dir":
			if name != "decrypt-backup" || len(args) == 0 {
				return fail(errors.New("invalid recovery arguments"))
			}
			value := args[0]
			args = args[1:]
			if arg == "--output" {
				output = value
			} else {
				attachments = value
			}
		default:
			if name == "decrypt-backup" && path == "" && !strings.HasPrefix(arg, "-") {
				path = arg
			} else {
				return fail(fmt.Errorf("unknown command argument %q", arg))
			}
		}
	}
	if name == "decrypt-backup" {
		if path == "" || output == "" {
			return fail(errors.New("recovery requires a backup path and --output"))
		}
		password, err := storage.RecoveryPassword(file)
		if err != nil {
			return fail(err)
		}
		if err := backup.Recover(path, password, output, attachments); err != nil {
			return fail(err)
		}
		fmt.Fprintln(stdout, "Recovered backup to", output)
		return 0
	}
	if name == "web" {
		addr := os.Getenv("SYNCWARDEN_WEB_LISTEN")
		if addr == "" {
			addr = "127.0.0.1:8787"
		}
		if err := webui.Serve(ctx, file, addr, log.New(stderr, "", log.LstdFlags)); err != nil {
			return fail(err)
		}
		return 0
	}
	if name != "sync" && name != "run" && name != "doctor" {
		fmt.Fprint(stderr, help)
		return 2
	}
	cfg, err := storage.Load(file)
	if err != nil {
		return fail(err)
	}
	logger := log.New(stderr, "", log.LstdFlags)
	if name == "doctor" {
		r := services.NewDiagnoser(cfg).Check(ctx)
		if jsonOutput {
			if err := json.NewEncoder(stdout).Encode(r); err != nil {
				return fail(err)
			}
		} else {
			for _, c := range r.Checks {
				status := "OK"
				if !c.OK {
					status = "FAIL"
				}
				fmt.Fprintf(stdout, "%s %s %s: %s\n", status, c.Account, c.Check, c.Detail)
			}
		}
		if r.Status != "success" {
			return 1
		}
		return 0
	}
	syncer := syncing.NewSynchronizer(cfg, logger)
	emit := func(report syncing.Report) error { return writeReport(stdout, report, jsonOutput) }

	if name == "sync" {
		report, err := syncer.Do(ctx, dry, false)
		if err != nil {
			if jsonOutput {
				if emitErr := emit(report); emitErr != nil {
					return fail(errors.Join(err, emitErr))
				}
			}
			return fail(err)
		}
		if err := emit(report); err != nil {
			return fail(errors.New("cannot write run report"))
		}
		return 0
	}
	watcher, err := syncing.NewWatcher(syncer, emit)
	if err != nil {
		return fail(err)
	}
	if err := watcher.Watch(ctx, dry); err != nil {
		return fail(err)
	}
	return 0
}

func writeReport(stdout io.Writer, report syncing.Report, jsonOutput bool) error {
	if !jsonOutput {
		for _, action := range report.Actions {
			if _, err := fmt.Fprintf(stdout, "%s %s %q (from=%q to=%q source_id=%q destination_id=%q folder=%q): %s\n", action.Action, action.Kind, action.Name, action.FromEndpoint, action.ToEndpoint, action.SourceID, action.DestinationID, action.Folder, action.Reason); err != nil {
				return err
			}
		}
		for _, conflict := range report.Conflicts {
			if _, err := fmt.Fprintf(stdout, "conflict %q (%s): %s\n", conflict.Name, strings.Join(conflict.Endpoints, ", "), conflict.Reason); err != nil {
				return err
			}
		}
		_, err := fmt.Fprintf(stdout, "%s: planned %d items, %d folders, %d attachments, %d edits, %d to trash; added %d items, %d folders, %d attachments; updated %d items; moved %d items to Trash; conflicts %d; skipped %d, deferred %d; backup_created=%t\n", report.Status, report.PlannedItems, report.PlannedFolders, report.PlannedAttachments, report.PlannedUpdates, report.PlannedTrash, report.AddedItems, report.AddedFolders, report.AddedAttachments, report.UpdatedItems, report.TrashedItems, len(report.Conflicts), report.Skipped, report.Limited, report.BackupCreated)
		return err
	}
	encoder := json.NewEncoder(stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(report)
}
