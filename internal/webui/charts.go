package webui

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

const (
	plotLeft   = 2
	plotRight  = 398
	plotTop    = 8
	plotBottom = 92
)

type plotTick struct {
	Label string
	Y     float64
}

type plotScale struct {
	Max   float64
	Ticks []plotTick
}

func newPlotScale(peak float64, divisions int, whole bool, label func(float64) string) plotScale {
	if peak <= 0 {
		peak = float64(divisions)
	}
	rawStep := peak / float64(divisions)
	magnitude := math.Pow(10, math.Floor(math.Log10(rawStep)))
	step := magnitude
	for _, nice := range []float64{1, 2, 2.5, 3, 4, 5, 10} {
		step = nice * magnitude
		if step >= rawStep {
			break
		}
	}
	if whole {
		step = max(1, math.Ceil(step))
	}
	scale := plotScale{Max: step * float64(divisions)}
	for i := divisions; i >= 0; i-- {
		scale.Ticks = append(scale.Ticks, plotTick{label(float64(i) * step), scale.y(float64(i) * step)})
	}
	return scale
}

func (s plotScale) y(value float64) float64 {
	return plotBottom - (plotBottom-plotTop)*value/s.Max
}

func plotX(start, end, at time.Time) float64 {
	if !end.After(start) {
		return (plotLeft + plotRight) / 2
	}
	return plotLeft + (plotRight-plotLeft)*float64(at.Sub(start))/float64(end.Sub(start))
}

func secondsTick(value float64) string { return fmt.Sprintf("%.4g s", value) }
func millisecondsTick(value float64) string {
	if value >= 1000 {
		return secondsTick(value / 1000)
	}
	return fmt.Sprintf("%.4g ms", value)
}
func countTick(value float64) string { return strconv.FormatInt(int64(value), 10) }
func bytesTick(value float64) string { return archiveSize(int64(value)) }

type plotTimeTick struct {
	Label     string
	Clock     time.Time
	Secondary bool
}

// timeTicks labels evenly spaced points across the plotted time window. Clock
// ticks are rendered in the browser's local time, with UTC as the fallback.
func timeTicks(start, end time.Time, days, now bool, divisions int) []plotTimeTick {
	var ticks []plotTimeTick
	if !end.After(start) {
		return []plotTimeTick{{Clock: end}}
	}
	for i := 0; i <= divisions; i++ {
		t := start.Add(end.Sub(start) * time.Duration(i) / time.Duration(divisions))
		tick := plotTimeTick{Secondary: divisions == 4 && i%2 == 1}
		switch {
		case i == divisions && now:
			tick.Label = "Now"
		case days:
			tick.Label = t.UTC().Format("Jan 2")
		default:
			tick.Clock = t
		}
		ticks = append(ticks, tick)
	}
	return ticks
}

type measuredPoint struct {
	at    time.Time
	value float64
	label string
}

type plottedPoint struct {
	X, Y  float64
	Label string
}

func plotLine(start, end time.Time, measurements []measuredPoint, scale plotScale) (string, []plottedPoint) {
	var line strings.Builder
	var points []plottedPoint
	for _, m := range measurements {
		x, y := plotX(start, end, m.at), scale.y(m.value)
		points = append(points, plottedPoint{x, y, m.label})
		fmt.Fprintf(&line, "%.2f,%.2f ", x, y)
	}
	return strings.TrimSpace(line.String()), points
}

type barValue struct {
	Items int
	Label string
}

type plottedBar struct {
	X, Y, Width, Height, SlotX, SlotWidth float64
	Label                                 string
}

type barPlot struct {
	Label    string
	Scale    plotScale
	Times    []plotTimeTick
	Centered bool
	Bars     []plottedBar
}

func newBarPlot(label string, values []barValue, times []plotTimeTick, centered bool) barPlot {
	var peak int
	for _, bar := range values {
		peak = max(peak, bar.Items)
	}
	plot := barPlot{Label: label, Scale: newPlotScale(float64(peak), 3, true, countTick), Times: times, Centered: centered}
	if len(values) == 0 {
		return plot
	}
	slot := float64(plotRight-plotLeft) / float64(len(values))
	width := min(24, slot*.62)
	for i, bar := range values {
		left := plotLeft + float64(i)*slot
		y := plot.Scale.y(float64(bar.Items))
		plot.Bars = append(plot.Bars, plottedBar{X: left + (slot-width)/2, Y: y, Width: width, Height: plotBottom - y, SlotX: left, SlotWidth: slot, Label: bar.Label})
	}
	return plot
}
