package webui

import (
	"testing"
	"time"
)

func TestChartGridAndMeasurementsShareScale(t *testing.T) {
	scale := newPlotScale(9.9, 3, false, secondsTick)
	if scale.Max != 12 || scale.Ticks[0].Label != "12 s" || scale.Ticks[1].Label != "8 s" ||
		scale.Ticks[1].Y != scale.y(8) || scale.Ticks[3].Y != plotBottom {
		t.Fatalf("incorrect duration scale: %+v", scale)
	}
	bars := newBarPlot("Transfers", []barValue{{52, "52 items"}, {0, "No transfers"}}, nil, false)
	if bars.Scale.Max != 60 || bars.Bars[0].Y+bars.Bars[0].Height != plotBottom ||
		bars.Bars[0].Y != bars.Scale.y(52) || bars.Bars[1].Height != 0 {
		t.Fatalf("incorrect transfer chart: %+v", bars)
	}
	end := time.Date(2026, 12, 13, 19, 0, 0, 0, time.UTC)
	start := end.Add(-24 * time.Hour)
	ticks := timeTicks(start, end, false, true, 4)
	if !ticks[2].Clock.Equal(start.Add(12*time.Hour)) || ticks[4].Label != "Now" ||
		plotX(start, end, ticks[2].Clock) != (plotLeft+plotRight)/2 {
		t.Fatalf("time labels must align with measurements: %+v", ticks)
	}
}
