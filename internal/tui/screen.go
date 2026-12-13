package tui

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Signal Deck. Color is supplementary: each selected control also has a
// visible marker, and status is always expressed in words.
type color uint8

const (
	bg color = iota
	inset
	border
	text
	muted
	lime
	cyan
	panel
	red
	amber
)

var themes = []struct {
	name   string
	colors [10]string
}{
	{"signal", [10]string{
		"14;24;28", "9;18;22", "83;108;115", "241;246;245", "176;195;201",
		"200;243;38", "105;228;224", "21;34;39", "255;133;143", "255;200;121",
	}},
	{"ocean", [10]string{
		"16;23;42", "9;14;29", "79;103;145", "238;244;255", "170;190;221",
		"111;239;196", "128;199;255", "31;45;73", "255;139;159", "247;202;126",
	}},
	{"ember", [10]string{
		"31;24;30", "20;15;20", "130;94;99", "255;245;234", "220;189;170",
		"255;183;103", "142;224;221", "57;39;46", "255;141;151", "246;222;138",
	}},
	{"light", [10]string{
		"246;248;252", "255;255;255", "125;146;165", "17;36;52", "66;86;104",
		"17;107;62", "6;93;142", "222;233;245", "166;36;58", "139;78;0",
	}},
}

type cell struct {
	ch       rune
	fg, back color
	bold     bool
}

type screen struct {
	w, h  int
	cells []cell
	theme int
	hits  []target
}

func newScreen(w, h int) *screen {
	// Bound both allocation and output on unusually large virtual terminals.
	w, h = min(240, max(w, 1)), min(100, max(h, 1))
	s := &screen{w: w, h: h, cells: make([]cell, w*h)}
	for i := range s.cells {
		s.cells[i] = cell{' ', text, bg, false}
	}
	return s
}

// Only single-cell printable characters enter terminal output. This also
// prevents process names and daemon errors from issuing control sequences,
// injecting line breaks or changing the direction of text on the card.
func clean(v string) string {
	return strings.Map(func(r rune) rune {
		if r >= ' ' && r <= '~' || r >= 0xa1 && r <= 0x52f && unicode.IsPrint(r) && !unicode.IsMark(r) ||
			strings.ContainsRune("–—…↑↓←→╭╮╯╰│─├▁▂▃▄▅▆▇█›‹", r) {
			return r
		}
		return '?'
	}, v)
}

func width(v string) int { return utf8.RuneCountInString(v) }

func clip(v string, w int) string {
	if w <= 0 {
		return ""
	}
	if width(v) <= w {
		return v
	}
	return string([]rune(v)[:w-1]) + "…"
}

func (s *screen) put(x, y int, v string, fg, back color, bold bool) {
	if y < 0 || y >= s.h {
		return
	}
	for _, c := range clean(v) {
		if x >= s.w {
			break
		}
		if x >= 0 {
			s.cells[y*s.w+x] = cell{c, fg, back, bold}
		}
		x++
	}
}

func (s *screen) right(end, y int, v string, fg, back color, bold bool) {
	s.put(end-width(v), y, v, fg, back, bold)
}

func (s *screen) center(y int, v string, c color) {
	v = clip(v, s.w)
	s.put((s.w-width(v))/2, y, v, c, inset, false)
}

func (s *screen) fill(y int, c color) {
	s.put(0, y, strings.Repeat(" ", s.w), text, c, false)
}

func (s *screen) frame(x, y, w, h int, title string, edge, back color) {
	bar := strings.Repeat("─", w-2)
	s.put(x, y, "╭"+bar+"╮", edge, bg, false)
	s.put(x+2, y, " "+clip(title, w-6)+" ", cyan, bg, true)
	for j := 1; j < h-1; j++ {
		s.put(x, y+j, "│"+strings.Repeat(" ", w-2)+"│", edge, back, false)
	}
	s.put(x, y+h-1, "╰"+bar+"╯", edge, bg, false)
}

// Diff whole rows to avoid flicker on slow links. All cursor movement and
// escape sequences are generated here, never supplied by the API.
func (s *screen) draw(prev *screen, colors bool) string {
	var b strings.Builder
	palette := themes[s.theme].colors
	if prev == nil || prev.w != s.w || prev.h != s.h || prev.theme != s.theme {
		prev = nil
		b.WriteString("\x1b[2J")
	}
	for y := 0; y < s.h; y++ {
		start := s.w * y
		line := s.cells[start : start+s.w]
		if prev != nil {
			same := true
			for i, c := range line {
				if c != prev.cells[start+i] {
					same = false
					break
				}
			}
			if same {
				continue
			}
		}
		fmt.Fprintf(&b, "\x1b[%d;1H", y+1)
		var last cell
		for i, c := range line {
			if colors && (i == 0 || c.fg != last.fg || c.back != last.back || c.bold != last.bold) {
				weight := ""
				if c.bold {
					weight = "1;"
				}
				fmt.Fprintf(&b, "\x1b[0;%s38;2;%s;48;2;%sm", weight, palette[c.fg], palette[c.back])
				last = c
			}
			b.WriteRune(c.ch)
		}
	}
	if colors && b.Len() > 0 {
		b.WriteString("\x1b[0m")
	}
	return b.String()
}

func (s *screen) graph(x, y, w, h int, m *meter, down bool) {
	title, ink := "Upload", lime
	value := func(v rate) float64 { return v.up }
	if down {
		title, ink = "Download", cyan
		value = func(v rate) float64 { return v.down }
	}
	s.frame(x, y, w, h, title, border, bg)
	current := m.current()
	label := speed(value(current), current.known)
	if current.known {
		label += "/s"
	}
	s.put(x+2, y+1, label, ink, bg, true)
	// Both plots cover the same samples, including on an even-width screen.
	n := min(w-4, len(m.history))
	if w >= 33 && n > 1 {
		s.right(x+w-2, y+1, fmt.Sprintf("%d samples", n), muted, bg, false)
	}
	data := m.history[len(m.history)-n:]
	var peak float64
	for _, r := range data {
		peak = max(peak, value(r))
	}
	if peak == 0 {
		return
	}
	const bars = " ▁▂▃▄▅▆▇█"
	ramp := []rune(bars)
	for i, v := range data {
		units := int(value(v)/peak*float64(8*(h-3)) + .5)
		if value(v) > 0 {
			units = max(1, units)
		}
		for j := 0; j < h-3; j++ {
			amount := max(0, min(8, units-j*8))
			if amount > 0 {
				s.put(x+w-2-n+i, y+h-2-j, string(ramp[amount]), ink, bg, false)
			}
		}
	}
}
