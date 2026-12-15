package webui

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"syncwarden/internal/backup"
	"syncwarden/internal/services"
)

type chartMark struct {
	Label string
	State string
}

type backupCoverage struct {
	Name string
	Days []chartMark
}

type transferDay struct {
	Label, Day string
	Items      int
}

type transferDirection struct {
	From, To string
	Items    int
}

type overviewMetrics struct {
	CheckHealth                       []chartMark
	CheckRate                         string
	CheckTimes                        []plotTimeTick
	SyncLine, SyncLatest, SyncAverage string
	SyncSamples                       int
	SyncScale                         plotScale
	SyncTimes                         []plotTimeTick
	SyncPoints                        []plottedPoint

	ArchiveCount                            int
	ArchiveStorage                          string
	ArchiveError                            bool
	ArchiveCoverage                         []backupCoverage
	ArchiveStart, ArchiveMiddle, ArchiveEnd string

	Transfers       services.RunSummary
	TransferPlot    barPlot
	TodayItems      int
	Directions      []transferDirection
	LastTransferRun *services.RunSummary
}

func (m *overviewMetrics) loadSync(runs []services.RunSummary, checks []services.RevisionCheck, now time.Time) {
	cutoff := now.Add(-historyWindow)
	var intervals [healthIntervals]healthCounts
	var successes, total int
	for _, check := range checks {
		if check.Finished.Before(cutoff) || check.Finished.After(now) {
			continue
		}
		total++
		slot := &intervals[min(int(check.Finished.Sub(cutoff)/healthInterval), healthIntervals-1)]
		if check.OK() {
			successes++
			slot.Successful++
		} else {
			slot.Failed++
		}
	}
	if total > 0 {
		m.CheckRate = fmt.Sprintf("%.1f%%", 100*float64(successes)/float64(total))
		m.CheckTimes = []plotTimeTick{{Label: "24h ago"}, {Label: "12h ago"}, {Label: "Now"}}
		for i, slot := range intervals {
			start := cutoff.Add(time.Duration(i) * healthInterval).UTC()
			label := fmt.Sprintf("%s–%s UTC", start.Format("Jan 2 15:04"), start.Add(healthInterval).Format("Jan 2 15:04"))
			state := ""
			if slot.Total() == 0 {
				label += " · No checks recorded"
			} else {
				state = "success"
				if slot.Failed > 0 {
					state = "error"
				}
				label += fmt.Sprintf(" · %d successful · %d failed", slot.Successful, slot.Failed)
			}
			m.CheckHealth = append(m.CheckHealth, chartMark{Label: label, State: state})
		}
	}

	var durations []measuredPoint
	var peak, sum float64
	for _, run := range runs {
		if run.IsFullSync() && run.Status == "success" && run.Duration > 0 {
			durations = append(durations, measuredPoint{run.Finished, run.Duration, fmt.Sprintf("%s · %.1f s", run.Finished.UTC().Format("Jan 2 15:04 UTC"), run.Duration)})
			peak = max(peak, run.Duration)
			sum += run.Duration
			if len(durations) == 24 {
				break
			}
		}
	}
	if len(durations) == 0 {
		return
	}
	m.SyncSamples = len(durations)
	m.SyncLatest = fmt.Sprintf("%.1f s", durations[0].value)
	m.SyncAverage = fmt.Sprintf("%.1f s", sum/float64(len(durations)))
	slices.Reverse(durations)
	start, end := durations[0].at, durations[len(durations)-1].at
	m.SyncScale = newPlotScale(peak, 2, false, secondsTick)
	m.SyncTimes = timeTicks(start, end, end.Sub(start) >= 24*time.Hour, false, 2)
	m.SyncLine, m.SyncPoints = plotLine(start, end, durations, m.SyncScale)
}

func (m *overviewMetrics) loadTransfers(runs []services.RunSummary, endpoints []dashboardEndpoint, now time.Time) {
	names := make(map[string]string, len(endpoints))
	for _, endpoint := range endpoints {
		names[endpoint.BackupRole] = endpoint.Name
	}
	day := now.UTC().Truncate(24 * time.Hour)
	start := day.AddDate(0, 0, -6)
	var days []transferDay
	for i := range 7 {
		date := start.AddDate(0, 0, i)
		days = append(days, transferDay{Label: date.Format("Jan 2"), Day: strconv.Itoa(date.Day())})
	}
	directions := make(map[[2]string]int)
	for _, run := range runs {
		if !run.HasTransfers() || run.Finished.After(now) {
			continue
		}
		if m.LastTransferRun == nil {
			m.LastTransferRun = &run
		}
		if run.Finished.Before(start) {
			continue
		}
		m.Transfers.Items += run.Items
		m.Transfers.Updates += run.Updates
		m.Transfers.Folders += run.Folders
		m.Transfers.Attachments += run.Attachments
		m.Transfers.Passkeys += run.Passkeys
		index := int(run.Finished.Sub(start) / (24 * time.Hour))
		days[index].Items += run.Items + run.Updates
		for _, flow := range run.Directions {
			directions[[2]string{flow.From, flow.To}] += flow.Items
		}
	}
	m.TodayItems = days[6].Items
	var bars []barValue
	var ticks []plotTimeTick
	for _, day := range days {
		bars = append(bars, barValue{day.Items, fmt.Sprintf("%s UTC · %d items", day.Label, day.Items)})
		ticks = append(ticks, plotTimeTick{Label: day.Day})
	}
	m.TransferPlot = newBarPlot("Daily item transfers in UTC", bars, ticks, true)
	for pair, count := range directions {
		m.Directions = append(m.Directions, transferDirection{names[pair[0]], names[pair[1]], count})
	}
	slices.SortFunc(m.Directions, func(a, b transferDirection) int {
		if a.Items != b.Items {
			return b.Items - a.Items
		}
		if a.From != b.From {
			return strings.Compare(a.From, b.From)
		}
		return strings.Compare(a.To, b.To)
	})
}

func (m *overviewMetrics) loadArchives(archives []backup.Record, endpoints []dashboardEndpoint, now time.Time) {
	day := now.UTC().Truncate(24 * time.Hour)
	start := day.AddDate(0, 0, -13)
	m.ArchiveStart, m.ArchiveMiddle, m.ArchiveEnd = start.Format("Jan 2"), start.AddDate(0, 0, 7).Format("Jan 2"), day.Format("Jan 2")
	m.ArchiveCount = len(archives)
	var totalBytes int64
	counts := make(map[string]map[string]int)
	for _, archive := range archives {
		totalBytes += archive.Size
		if counts[archive.Role] == nil {
			counts[archive.Role] = make(map[string]int)
		}
		counts[archive.Role][backup.Bucket(archive.Created, "daily")]++
	}
	m.ArchiveStorage = archiveSize(totalBytes)
	for _, endpoint := range endpoints {
		row := backupCoverage{Name: endpoint.Name}
		for i := range 14 {
			date := start.AddDate(0, 0, i)
			count := counts[endpoint.BackupRole][backup.Bucket(date, "daily")]
			state := ""
			if count > 0 {
				state = "success"
			}
			row.Days = append(row.Days, chartMark{fmt.Sprintf("%s UTC · %d retained", date.Format("Jan 2"), count), state})
		}
		m.ArchiveCoverage = append(m.ArchiveCoverage, row)
	}
}
