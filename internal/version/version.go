// Package version describes the running Syncwarden build.
package version

import "runtime/debug"

const Value = "0.1.1"

var revision string

func String() string {
	commit := revision
	var modified bool
	if commit == "" {
		if info, ok := debug.ReadBuildInfo(); ok {
			for _, setting := range info.Settings {
				switch setting.Key {
				case "vcs.revision":
					commit = setting.Value
				case "vcs.modified":
					modified = setting.Value == "true"
				}
			}
		}
	}
	if commit == "" {
		commit = "unknown"
	} else {
		commit = commit[:min(len(commit), 7)]
		if modified {
			commit += "-dirty"
		}
	}
	return "syncwarden v" + Value + " (" + commit + ")"
}
