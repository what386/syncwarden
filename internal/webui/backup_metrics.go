package webui

import (
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"syncwarden/internal/backup"
)

type backupHealthRow struct {
	Name string
	Days []chartMark
}

type storageShare struct {
	Name, Size, Color string
	X, Width          float64
}

func storageShares(vaults []backupVault, total int64) []storageShare {
	if total == 0 {
		return nil
	}
	palette := []string{"#85e5c8", "#83b3ec", "#e6c479", "#c6a7ec", "#f094aa", "#8ec881", "#e7a579", "#79cdd8"}
	shares := make([]storageShare, 0, len(vaults))
	var used int64
	for i, vault := range vaults {
		if vault.Bytes == 0 {
			continue
		}
		color := fmt.Sprintf("hsl(%.2f, 68%%, 67%%)", math.Mod(float64(i)*137.508, 360))
		if i < len(palette) {
			color = palette[i]
		}
		x := 100 * float64(used) / float64(total)
		used += vault.Bytes
		end := 100 * float64(used) / float64(total)
		shares = append(shares, storageShare{
			Name: vault.Name, Size: archiveSize(vault.Bytes), Color: color, X: x, Width: end - x,
		})
	}
	return shares
}

func backupHealth(vaults []backupVault, history backup.History, now time.Time) []backupHealthRow {
	today := now.UTC().Truncate(24 * time.Hour)
	var rows []backupHealthRow
	for _, vault := range vaults {
		if !vault.Configured {
			continue
		}
		row := backupHealthRow{Name: vault.Name}
		for i := -13; i <= 0; i++ {
			day := today.AddDate(0, 0, i)
			end := day.AddDate(0, 0, 1)
			state := "No data"
			for _, capture := range history.Captures {
				if capture.At.Before(day) || !capture.At.Before(end) {
					continue
				}
				if slices.Contains(capture.Failed, vault.Role) {
					state = "Failed"
				}
				if state != "Failed" && slices.Contains(capture.Saved, vault.Role) {
					state = "Successful"
				}
			}
			if state == "No data" && !end.After(now) && missedBackup(history, vault.Role, day, end) {
				state = "Missed"
			}
			row.Days = append(row.Days, chartMark{dateLabel(day) + " · " + state, state})
		}
		rows = append(rows, row)
	}
	return rows
}

func dateLabel(t time.Time) string { return t.UTC().Format("Jan 2, 2006 UTC") }

func missedBackup(history backup.History, role string, day, end time.Time) bool {
	for i := len(history.Schedule) - 1; i >= 0; i-- {
		schedule := history.Schedule[i]
		if !schedule.At.Before(end) {
			continue
		}
		if !slices.Contains(schedule.Roles, role) || !backup.NextPeriod(day, schedule.Cadence).Equal(end) {
			return false
		}
		start := day
		switch schedule.Cadence {
		case "weekly":
			start = end.AddDate(0, 0, -7)
		case "monthly":
			start = end.AddDate(0, -1, 0)
		}
		if schedule.At.After(start) {
			return false
		}
		for _, capture := range history.Captures {
			if !capture.At.Before(start) && capture.At.Before(end) &&
				(slices.Contains(capture.Saved, role) || slices.Contains(capture.Failed, role)) {
				return false
			}
		}
		return true
	}
	return false
}

type storagePoint struct {
	X, Y   float64
	Label  string
	Pruned bool
}

type backupStorage struct {
	Growth, Line, Area string
	Points             []storagePoint
	Scale              plotScale
	Times              []plotTimeTick
}

func storageTrend(history []backup.StorageSample, current backup.StorageSample, days int) backupStorage {
	start := current.At.UTC().AddDate(0, 0, -days)
	var samples []backup.StorageSample
	var baseline *backup.StorageSample
	for _, sample := range history {
		if sample.At.After(current.At) {
			continue
		}
		if !sample.At.After(start) {
			baseline = &sample
		} else {
			samples = append(samples, sample)
		}
	}
	result := backupStorage{}
	if baseline != nil {
		result.Growth = signedBytes(current.Bytes - baseline.Bytes)
		baseline.At = start
		samples = append([]backup.StorageSample{*baseline}, samples...)
	}
	if len(samples) > 0 && samples[len(samples)-1].Bytes != current.Bytes {
		samples = append(samples, current)
	} else if len(samples) > 0 {
		last := current
		last.Archives = samples[len(samples)-1].Archives
		samples = append(samples, last)
	}
	if len(samples) < 2 {
		return result
	}
	var highest int64 = 1
	for _, sample := range samples {
		highest = max(highest, sample.Bytes)
	}
	result.Scale = newPlotScale(float64(highest), 3, true, bytesTick)
	result.Times = timeTicks(start, current.At, true, true, 4)
	var line strings.Builder
	for i, sample := range samples {
		x := plotX(start, current.At, sample.At)
		y := result.Scale.y(float64(sample.Bytes))
		label := fmt.Sprintf("%s · %s · %d archives", sample.At.UTC().Format("Jan 2 15:04 UTC"), archiveSize(sample.Bytes), sample.Archives)
		if i == 0 {
			fmt.Fprintf(&line, "M%.2f %.2f", x, y)
		} else {
			fmt.Fprintf(&line, " H%.2f V%.2f", x, y)
			if delta := sample.Bytes - samples[i-1].Bytes; delta != 0 {
				label += " · " + signedBytes(delta)
			}
			if sample.Pruned > 0 {
				label += fmt.Sprintf(" · %d pruned", sample.Pruned)
			}
		}
		result.Points = append(result.Points, storagePoint{x, y, label, sample.Pruned > 0})
	}
	result.Line = line.String()
	result.Area = fmt.Sprintf("%s L%.2f 92 L%.2f 92 Z", result.Line, result.Points[len(result.Points)-1].X, result.Points[0].X)
	return result
}

func signedBytes(delta int64) string {
	if delta < 0 {
		return "−" + archiveSize(-delta)
	}
	if delta > 0 {
		return "+" + archiveSize(delta)
	}
	return archiveSize(0)
}
