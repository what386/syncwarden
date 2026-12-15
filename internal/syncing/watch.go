package syncing

import (
	"context"
	"errors"
	"fmt"
	"log"
	"slices"
	"time"
)

type Probe interface {
	Revision(context.Context) (int64, error)
}
type ProbeResult struct {
	Index     int
	Elapsed   time.Duration
	OK        bool
	Recovered bool
}

type Watcher struct {
	Probes    []Probe
	Names     []string
	Run       func(context.Context, bool, bool) (Report, error)
	Due       func() bool
	PollEvery time.Duration
	Wait      func(context.Context, time.Duration) error
	Emit      func(Report) error
	Log       *log.Logger
	Checked   func()
	CycleDone func(error)
	Probed    func([]ProbeResult, time.Time)
	Waiting   func(time.Time)
}

func Wait(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
func NewWatcher(s *Synchronizer, emit func(Report) error) (*Watcher, error) {
	cfg := s.Config
	w := &Watcher{Run: s.Do, Due: s.BackupDue, PollEvery: cfg.Sync.PollEvery, Wait: Wait, Emit: emit, Log: s.Log}
	roles := EndpointRoles(cfg)
	for i, endpoint := range cfg.Endpoints {
		name := "syncwarden:" + cfg.Sync.StateDir + ":" + roles[i] + ":" + endpoint.Server + ":" + endpoint.ClientID
		api, err := NewAPI(endpoint.Account, DeviceID(name), min(30*time.Second, cfg.Sync.CLITimeout))
		if err != nil {
			return nil, err
		}
		w.Probes = append(w.Probes, api)
		w.Names = append(w.Names, endpoint.Name)
	}
	return w, nil
}
func (w *Watcher) revisions(ctx context.Context) ([]int64, error) {
	revisions := make([]int64, len(w.Probes))
	var results []ProbeResult
	if w.Probed != nil {
		defer func() { w.Probed(results, time.Now().UTC()) }()
	}
	for i, probe := range w.Probes {
		start := time.Now()
		revision, err := probe.Revision(ctx)
		if w.Probed != nil {
			result := ProbeResult{Index: i, Elapsed: time.Since(start), OK: err == nil}
			if api, ok := probe.(*API); ok {
				result.Recovered = api.recoveredRevision
			}
			results = append(results, result)
		}
		if err != nil {
			name := fmt.Sprintf("Endpoint %d", i+1)
			if i < len(w.Names) {
				name = w.Names[i]
			}
			return nil, fmt.Errorf("%s revision: %w", name, err)
		}
		revisions[i] = revision
	}
	if w.Checked != nil {
		w.Checked()
	}
	return revisions, nil
}
func (w *Watcher) Watch(ctx context.Context, dryRun bool) error {
	if w.PollEvery <= 0 {
		return errors.New("poll interval must be positive")
	}
	if w.Wait == nil {
		w.Wait = Wait
	}
	if w.Log != nil {
		w.Log.Printf("Revision watcher started: poll_every=%s dry_run=%t", w.PollEvery, dryRun)
		defer w.Log.Print("Revision watcher stopped")
	}
	var checkpoint []int64
	pending := false
	retry := w.PollEvery
	emit := func(report Report) error {
		if report.Status != "success" {
			return errors.New("scheduled operation did not report success")
		}
		if w.Emit != nil {
			return w.Emit(report)
		}
		return nil
	}
	for ctx.Err() == nil {
		if w.Waiting != nil {
			w.Waiting(time.Time{})
		}
		delay := w.PollEvery
		cycle := func() error {
			observed, err := w.revisions(ctx)
			if err != nil {
				return err
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if checkpoint == nil || !slices.Equal(observed, checkpoint) || pending {
				if w.Log != nil {
					w.Log.Print("Sync requested: startup, revision change, or pending verification")
				}
				// A stop signal prevents another operation, but lets the active one finish.
				report, err := w.Run(context.Background(), dryRun, false)
				if err != nil {
					return err
				}
				if err := emit(report); err != nil {
					return err
				}
				if ctx.Err() != nil {
					return ctx.Err()
				}
				after, err := w.revisions(ctx)
				if err != nil {
					return err
				}
				checkpoint = observed
				pending = !slices.Equal(after, observed) || !dryRun && report.Limited > 0
			} else if w.Due() {
				if w.Log != nil {
					w.Log.Print("Scheduled backup capture is due")
				}
				report, err := w.Run(context.Background(), dryRun, true)
				if err != nil {
					return err
				}
				if err := emit(report); err != nil {
					return err
				}
			}
			return nil
		}
		err := cycle()
		if ctx.Err() != nil {
			return nil
		}
		if w.CycleDone != nil {
			w.CycleDone(err)
		}
		if err != nil {
			cap := max(w.PollEvery, 15*time.Minute)
			if retry > cap/2 {
				retry = cap
			} else {
				retry = min(cap, retry*2)
			}
			delay = retry
			var failure *APIError
			if errors.As(err, &failure) {
				delay = max(delay, failure.RetryAfter)
			}
			if w.Log != nil {
				w.Log.Printf("Scheduled check or operation failed: %s; retry in %s", err, delay)
			}
		} else {
			retry = w.PollEvery
		}
		if w.Waiting != nil {
			w.Waiting(time.Now().Add(delay).UTC())
		}
		if err := w.Wait(ctx, delay); err != nil {
			return nil
		}
	}
	return nil
}
