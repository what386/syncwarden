package webui

import (
	"fmt"
	"slices"
	"time"

	"syncwarden/internal/services"
	"syncwarden/internal/storage"
	"syncwarden/internal/syncing"
)

const (
	historyWindow   = 24 * time.Hour
	healthInterval  = 30 * time.Minute
	healthIntervals = int(historyWindow / healthInterval)
)

type healthCounts struct {
	Successful, Partial, Failed int
}

func (c healthCounts) Total() int { return c.Successful + c.Partial + c.Failed }

func (c *healthCounts) add(result string) {
	switch result {
	case "Successful":
		c.Successful++
	case "Partial":
		c.Partial++
	case "Failed":
		c.Failed++
	}
}

type healthIntervalSummary struct {
	Start, End time.Time
	healthCounts
	Checks, Syncs int
}

func (s healthIntervalSummary) State() string {
	switch {
	case s.Failed > 0:
		return "Failed"
	case s.Partial > 0:
		return "Warning"
	case s.Successful > 0:
		return "Successful"
	default:
		return "No data"
	}
}

type historySeries struct {
	Name, Latest, Mean, Peak, Line, Color string
	Points                                []plottedPoint
}

type latencyBucket struct {
	sum, count int64
}

type transferInterval struct {
	Start, End time.Time
	Items      int
}

type historyMetrics struct {
	Health                       healthCounts
	Rate                         string
	Intervals                    []healthIntervalSummary
	Duration                     historySeries
	Latency                      []historySeries
	HasLatency                   bool
	Transfers                    barPlot
	Times                        []plotTimeTick
	DurationScale, LatencyScale  plotScale
	Items, Passkeys, Attachments int
}

func (m historyMetrics) LatestInterval() int { return len(m.Intervals) - 1 }

func buildHistoryMetrics(cfg storage.Config, now time.Time, operations []historyOperation, checks []services.RevisionCheck) historyMetrics {
	start := now.Add(-historyWindow)
	m := historyMetrics{Times: timeTicks(start, now, false, true, 4)}
	var transfers []transferInterval
	for i := range healthIntervals {
		t := start.Add(time.Duration(i) * healthInterval)
		m.Intervals = append(m.Intervals, healthIntervalSummary{Start: t, End: t.Add(healthInterval)})
	}
	for i := range 12 {
		t := start.Add(time.Duration(i) * 2 * time.Hour)
		transfers = append(transfers, transferInterval{Start: t, End: t.Add(2 * time.Hour)})
	}

	var fullSyncs []measuredPoint
	var sum, peak float64
	for _, op := range operations {
		if !op.healthOperation() || op.Finished.Before(start) || op.Finished.After(now) {
			continue
		}
		elapsed := op.Finished.Sub(start)
		slot := &m.Intervals[min(int(elapsed/healthInterval), healthIntervals-1)]
		slot.add(op.Result)
		m.Health.add(op.Result)
		if op.Type == "Revision check" {
			slot.Checks++
			continue
		}
		slot.Syncs++
		items := op.Items + op.Updates
		m.Items += items
		m.Passkeys += op.Passkeys
		m.Attachments += op.Attachments
		column := &transfers[min(int(elapsed/(2*time.Hour)), len(transfers)-1)]
		column.Items += items

		if op.Duration > 0 {
			fullSyncs = append(fullSyncs, measuredPoint{op.Finished, op.Duration,
				fmt.Sprintf("%s · %s · %.1f s · %s", op.Finished.UTC().Format("15:04 UTC"), op.Trigger, op.Duration, op.Result)})
			sum += op.Duration
			peak = max(peak, op.Duration)
		}
	}
	if total := m.Health.Total(); total > 0 {
		m.Rate = fmt.Sprintf("%.1f%%", 100*float64(m.Health.Successful)/float64(total))
	}
	if n := len(fullSyncs); n > 0 {
		m.Duration.Latest = fmt.Sprintf("%.1f s", fullSyncs[0].value)
		m.Duration.Mean = fmt.Sprintf("%.1f s", sum/float64(n))
		m.Duration.Peak = fmt.Sprintf("%.1f s", peak)
		slices.Reverse(fullSyncs)
		m.DurationScale = newPlotScale(peak, 3, false, secondsTick)
		m.Duration.Line, m.Duration.Points = plotLine(start, now, fullSyncs, m.DurationScale)
	}
	var bars []barValue
	for _, transfer := range transfers {
		bars = append(bars, barValue{transfer.Items, fmt.Sprintf("%s–%s UTC · %d items",
			transfer.Start.UTC().Format("15:04"), transfer.End.UTC().Format("15:04"), transfer.Items)})
	}
	m.Transfers = newBarPlot("Item transfers in two-hour intervals", bars, m.Times, false)
	m.loadLatency(cfg, start, now, checks)
	return m
}

func (m *historyMetrics) loadLatency(cfg storage.Config, start, now time.Time, checks []services.RevisionCheck) {
	type endpointLatency struct {
		buckets  [healthIntervals]latencyBucket
		latest   time.Time
		latestMs int64
	}
	byRole := make(map[string]*endpointLatency)
	for _, check := range checks {
		if check.Finished.Before(start) || check.Finished.After(now) {
			continue
		}
		index := min(int(check.Finished.Sub(start)/healthInterval), healthIntervals-1)
		for _, sample := range check.Samples {
			if !sample.OK {
				continue
			}
			latency := byRole[sample.Role]
			if latency == nil {
				latency = &endpointLatency{}
				byRole[sample.Role] = latency
			}
			slot := &latency.buckets[index]
			slot.sum += sample.Millis
			slot.count++
			if check.Finished.After(latency.latest) {
				latency.latest, latency.latestMs = check.Finished, sample.Millis
			}
		}
	}
	roles := syncing.EndpointRoles(cfg)
	points := make([][]measuredPoint, len(roles))
	var peak float64
	for i, role := range roles {
		series := historySeries{Name: cfg.Endpoints[i].Name, Color: fmt.Sprintf("series-%d", i%5)}
		if latency := byRole[role]; latency != nil {
			m.HasLatency = true
			series.Latest = fmt.Sprintf("%d ms", latency.latestMs)
			for n, b := range latency.buckets {
				if b.count == 0 {
					continue
				}
				average := float64(b.sum) / float64(b.count)
				peak = max(peak, average)
				t := start.Add(time.Duration(n)*healthInterval + healthInterval/2)
				points[i] = append(points[i], measuredPoint{t, average, fmt.Sprintf("%s · %s · %.1f ms average", series.Name, t.UTC().Format("15:04 UTC"), average)})
			}
		}
		m.Latency = append(m.Latency, series)
	}
	m.LatencyScale = newPlotScale(peak, 3, true, millisecondsTick)
	for i := range m.Latency {
		m.Latency[i].Line, m.Latency[i].Points = plotLine(start, now, points[i], m.LatencyScale)
	}
}
