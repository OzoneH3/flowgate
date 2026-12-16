package tui

import (
	"fmt"
	"strings"
	"time"
)

type graphWindow struct {
	history                rateHistory
	current, peak, average rate
	span                   string
}

func (h rateHistory) window(cols int) graphWindow {
	h = h[max(0, len(h)-2*cols):]
	w := graphWindow{history: h}
	if len(h) == 0 {
		return w
	}
	w.current = h[len(h)-1].rate
	timed := !h[0].start.IsZero()
	known := 0
	for i, v := range h {
		if !v.end.After(v.start) || i > 0 && !v.start.Equal(h[i-1].end) {
			timed = false
		}
		if v.known {
			w.peak.down = max(w.peak.down, v.down)
			w.peak.up = max(w.peak.up, v.up)
			w.average.down += v.down
			w.average.up += v.up
			known++
		}
	}
	if known == 0 {
		return w
	}
	w.peak.known, w.average.known = true, true
	w.average.down /= float64(known)
	w.average.up /= float64(known)
	w.span = countLabel(known, "sample")
	if timed {
		d := h[len(h)-1].end.Sub(h[0].start)
		switch {
		case d < time.Millisecond:
			w.span = "<1ms"
		case d < time.Second:
			w.span = d.Round(time.Millisecond).String()
		case d.Round(time.Second) < time.Minute:
			w.span = d.Round(time.Second).String()
		default:
			seconds := int(d.Round(time.Second) / time.Second)
			w.span = fmt.Sprintf("%dm %02ds", seconds/60, seconds%60)
		}
	}
	return w
}

type plotSide struct {
	y, step int
	arrow   string
	ramp    [3]color
	value   func(rate) float64
}

// Each column contains two consecutive samples. The newest sample is always
// the right-hand one, even when the history is shorter than the plot.
func (s *screen) graphs(w, h int, m *model) {
	const y = 1
	title, source, history := "Network", "All interfaces", m.meter.history
	if link := m.links.current(); link != nil {
		title, source, history = "Link bytes", link.id.name, link.history
	}
	s.frame(0, y, w, h, title, network, bg)
	divider := w - min(25, max(19, w/4))
	cols := divider - 1
	window := history.window(cols)
	s.put(divider, y, "┬", network, bg, false)
	s.put(divider, y+h-1, "┴", network, bg, false)
	s.caption(divider+2, y, "Download", network, cyan, false)
	s.caption(divider+2, y+h-1, "Upload", network, lime, true)
	for j := 1; j < h-1; j++ {
		s.put(divider, y+j, "│", network, bg, false)
	}
	if h%2 != 0 {
		mid := y + h/2
		s.put(1, mid, strings.Repeat(" ·", cols/2), grid, bg, false)
		s.put(divider, mid, "├"+strings.Repeat("─", w-divider-2)+"┤", network, bg, false)
	}

	rows := (h - 2) / 2
	s.trafficPlot(window, cols, rows, w, m.syncScale, plotSide{
		y: y + 1, step: 1, arrow: "↓", ramp: [3]color{downLow, downMid, cyan},
		value: func(v rate) float64 { return v.down },
	})
	s.trafficPlot(window, cols, rows, w, m.syncScale, plotSide{
		y: y + h - 2, step: -1, arrow: "↑", ramp: [3]color{upLow, upMid, lime},
		value: func(v rate) float64 { return v.up },
	})
	if window.span != "" {
		s.caption(divider-width(window.span)-3, y, window.span, network, muted, false)
	} else {
		msg := clip("Waiting for samples…", cols-2)
		s.put(1+(cols-width(msg))/2, y+h/2, msg, muted, bg, false)
	}
	s.graphControls(divider, y+h-1, m, source)
}

func (m *model) scaleLabel() string {
	if m.syncScale {
		return "Sync"
	}
	return "Auto"
}

func (s *screen) graphControls(divider, y int, m *model, source string) {
	scale := m.scaleLabel()
	if m.card != nil || m.details {
		s.caption(2, y, scale, network, text, true)
		s.caption(10, y, source, network, muted, true)
		return
	}
	s.caption(2, y, "g "+scale, network, text, true)
	s.put(3, y, "g", cyan, bg, true)
	s.target(2, y, 8, 1, "key", 0, "g")
	if len(m.links.devices) == 0 {
		s.caption(11, y, source, network, muted, true)
		return
	}
	// Preserve the full interface name even at the narrowest split.
	label := "[ " + source + " ]"
	if 11+width(label)+2 >= divider {
		label = "[" + source + "]"
	}
	x := min(11, divider-width(label)-3)
	s.caption(x, y, label, network, text, true)
	s.put(x+1, y, "[", cyan, bg, true)
	s.put(x+width(label), y, "]", cyan, bg, true)
	s.target(x, y, 2, 1, "key", 0, "[")
	s.target(x+2, y, width(label), 1, "key", 0, "]")
}

// Draw from the outside of the box toward its center. Both halves cover the
// same known samples. Sync changes only the scale, never the stated peaks.
func (s *screen) trafficPlot(window graphWindow, cols, rows, w int, syncScale bool, side plotSide) {
	metric := func(row int, label string, v float64, ok bool, ink color) {
		if row >= rows {
			return
		}
		yy := side.y + row*side.step
		s.put(cols+3, yy, label, ink, bg, row == 0)
		end := w - 2
		size := rateLabel(v, ok, end-cols-3-width(label)-3)
		if size != "—" {
			size += "/s"
		}
		s.right(end, yy, size, ink, bg, row == 0)
	}
	metric(0, side.arrow, side.value(window.current), window.current.known, side.ramp[2])
	metric(1, "Peak", side.value(window.peak), window.peak.known, muted)
	metric(2, "Avg", side.value(window.average), window.average.known, muted)
	scale := side.value(window.peak)
	if syncScale {
		scale = max(window.peak.down, window.peak.up)
	}
	if scale <= 0 {
		return
	}
	if peak := side.value(window.peak); syncScale && peak > 0 && peak/scale*float64(4*rows) < .5 {
		msg := side.arrow + " Below graph resolution"
		s.put(1+(cols-width(msg))/2, side.y+side.step*(rows/2), msg, muted, bg, false)
		return
	}

	// Unicode Braille uses a non-sequential fourth row (dots 7 and 8).
	// Keep generated graph glyphs separate from untrusted terminal text.
	dots := [2][4]rune{{1, 2, 4, 64}, {8, 16, 32, 128}}
	for i, sample := range window.history {
		v := side.value(sample.rate)
		if !sample.known || v <= 0 {
			continue
		}
		pos := 2*cols - len(window.history) + i
		units := int(v/scale*float64(4*rows) + 0.5)
		if !syncScale {
			units = max(1, units)
		}
		for j := 0; j < rows && units > 0; j++ {
			yy := side.y + (rows-1-j)*side.step
			cell := &s.cells[yy*s.w+1+pos/2]
			if cell.ch == ' ' {
				cell.ch = 0x2800
			}
			for k := 0; k < min(units, 4); k++ {
				line := k
				if side.step > 0 {
					line = 3 - k
				}
				cell.ch |= dots[pos%2][line]
			}
			cell.fg = side.ramp[(j+1)*2/rows]
			units -= 4
		}
	}
}
