package syncing

import (
	"bytes"
	"context"
	"errors"
	"log"
	"testing"
	"time"
)

type probeFunc func(context.Context) (int64, error)

func (p probeFunc) Revision(ctx context.Context) (int64, error) { return p(ctx) }
func testWatcher(t *testing.T) (*Watcher, context.Context, context.CancelFunc, *[2]int64, *[]bool, *[]time.Duration) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	revs := &[2]int64{1, 1}
	calls := &[]bool{}
	waits := &[]time.Duration{}
	w := &Watcher{PollEvery: time.Minute, Due: func() bool { return false }, Log: log.New(&bytes.Buffer{}, "", 0)}
	w.Probes = []Probe{probeFunc(func(context.Context) (int64, error) { return revs[0], nil }), probeFunc(func(context.Context) (int64, error) { return revs[1], nil })}
	w.Run = func(_ context.Context, dry, backup bool) (Report, error) {
		*calls = append(*calls, backup)
		return Report{Status: "success"}, nil
	}
	w.Wait = func(context.Context, time.Duration) error {
		*waits = append(*waits, time.Minute)
		if len(*waits) >= 3 {
			cancel()
			return ctx.Err()
		}
		return nil
	}
	return w, ctx, cancel, revs, calls, waits
}
func TestUnchangedRevisionsNeverTriggerPeriodicFullSync(t *testing.T) {
	w, ctx, cancel, _, calls, _ := testWatcher(t)
	defer cancel()
	if err := w.Watch(ctx, false); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 1 || (*calls)[0] {
		t.Fatal("unchanged polls performed another sync")
	}
}
func TestEitherSideChangeAndOwnWritesAreDetected(t *testing.T) {
	for _, side := range []int{0, 1} {
		t.Run(string(rune('a'+side)), func(t *testing.T) {
			w, ctx, cancel, revs, calls, _ := testWatcher(t)
			defer cancel()
			waits := 0
			w.Wait = func(context.Context, time.Duration) error {
				waits++
				if waits == 1 {
					revs[side] = 2
				}
				if waits == 3 {
					cancel()
					return ctx.Err()
				}
				return nil
			}
			w.Watch(ctx, false)
			if len(*calls) != 2 {
				t.Fatal("revision change ignored")
			}
		})
	}
	w, ctx, cancel, revs, calls, _ := testWatcher(t)
	defer cancel()
	original := w.Run
	w.Run = func(c context.Context, d, b bool) (Report, error) {
		report, err := original(c, d, b)
		revs[1] = 2
		return report, err
	}
	w.Watch(ctx, false)
	if len(*calls) != 2 {
		t.Fatal("own writes did not settle after one verification pass")
	}
}
func TestIndependentBackupOnUnchangedVault(t *testing.T) {
	w, ctx, cancel, _, calls, _ := testWatcher(t)
	defer cancel()
	due := false
	waits := 0
	w.Due = func() bool { return due }
	original := w.Run
	w.Run = func(c context.Context, d, b bool) (Report, error) { due = false; return original(c, d, b) }
	w.Wait = func(context.Context, time.Duration) error {
		waits++
		if waits == 1 {
			due = true
		}
		if waits == 3 {
			cancel()
			return ctx.Err()
		}
		return nil
	}
	w.Watch(ctx, false)
	if len(*calls) != 2 || (*calls)[0] || !(*calls)[1] {
		t.Fatal("backup capture did not run independently")
	}
}
func TestFailedRunRemainsPendingAndHonorsRetryAfter(t *testing.T) {
	w, ctx, cancel, _, calls, _ := testWatcher(t)
	defer cancel()
	attempts := 0
	w.Run = func(context.Context, bool, bool) (Report, error) {
		attempts++
		if attempts == 1 {
			return Report{}, &APIError{Status: 429, RetryAfter: 5 * time.Minute}
		}
		*calls = append(*calls, false)
		cancel()
		return Report{Status: "success"}, nil
	}
	var delay time.Duration
	w.Wait = func(_ context.Context, d time.Duration) error { delay = d; return nil }
	w.Watch(ctx, false)
	if attempts != 2 || len(*calls) != 1 || delay != 5*time.Minute {
		t.Fatal("failed operation was acknowledged or retried too early")
	}
}
func TestConcurrentChangeAndLimitsStayPending(t *testing.T) {
	w, ctx, cancel, revs, calls, _ := testWatcher(t)
	defer cancel()
	original := w.Run
	w.Run = func(c context.Context, d, b bool) (Report, error) {
		report, err := original(c, d, b)
		if len(*calls) == 1 {
			revs[0] = 2
		}
		if len(*calls) == 2 {
			report.Limited = 1
		}
		return report, err
	}
	w.Watch(ctx, false)
	if len(*calls) != 3 {
		t.Fatal("pending changes lost")
	}
}
func TestImmediateStartAndGracefulActiveShutdown(t *testing.T) {
	w, ctx, cancel, _, calls, _ := testWatcher(t)
	defer cancel()
	waited := false
	w.Wait = func(context.Context, time.Duration) error { waited = true; return nil }
	w.Run = func(active context.Context, _ bool, b bool) (Report, error) {
		if waited {
			t.Fatal("initial sync waited for a polling interval")
		}
		cancel()
		if active.Err() != nil {
			t.Fatal("active sync was canceled")
		}
		*calls = append(*calls, b)
		return Report{Status: "success"}, nil
	}
	w.Watch(ctx, false)
	if len(*calls) != 1 {
		t.Fatal("shutdown ran more jobs")
	}
}
func TestWaitInterruptsPromptly(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if !errors.Is(Wait(ctx, time.Hour), context.Canceled) {
		t.Fatal("wait ignored cancellation")
	}
}
