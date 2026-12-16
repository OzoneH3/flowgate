package tui

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"flowgate/internal/daemon"
)

// Each selected control also has a visible marker in monochrome.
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
	network
	grid
	downLow
	downMid
	upLow
	upMid
	colorCount
)

type palette [colorCount]string

var themes = []struct {
	name   string
	colors palette
}{
	{"signal", palette{
		"13;16;23", "8;11;17", "127;146;188", "231;237;247", "156;173;192",
		"135;234;162", "103;215;255", "32;53;74", "255;126;140", "255;202;116",
		"171;146;240", "54;70;89", "55;106;162", "70;164;226", "42;122;99", "71;187;141",
	}},
	{"ocean", palette{
		"16;23;42", "9;14;29", "135;152;208", "238;244;255", "170;190;221",
		"111;239;196", "128;199;255", "34;55;87", "255;139;159", "247;202;126",
		"109;192;204", "56;76;110", "63;99;167", "95;150;217", "39;120;136", "62;183;163",
	}},
	{"ember", palette{
		"31;24;30", "20;15;20", "169;152;194", "255;245;234", "220;189;170",
		"255;183;103", "142;224;221", "76;47;50", "255;141;151", "246;222;138",
		"208;147;193", "92;66;72", "58;115;134", "89;172;179", "161;72;52", "224;126;70",
	}},
	{"light", palette{
		"246;248;252", "255;255;255", "92;111;149", "17;36;52", "66;86;104",
		"17;107;62", "6;93;142", "210;227;242", "166;36;58", "139;78;0",
		"104;77;152", "183;198;214", "119;169;209", "51;126;180", "109;177;157", "42;142;107",
	}},
}

type cell struct {
	ch       rune
	fg, back color
	bold     bool
}

type screen struct {
	w, h       int
	cells      []cell
	theme      int
	hits       []target
	reviewed   *daemon.Event
	generation string
}

const maxWidth = 240

func newScreen(w, h int) *screen {
	// Bound both allocation and output on unusually large virtual terminals.
	w, h = min(maxWidth, max(w, 1)), min(100, max(h, 1))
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
			strings.ContainsRune("–—…↑↓←→╭╮╯╰│─├┤┬┴┐┌┘└▁▂▃▄▅▆▇█■›‹", r) {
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

// Keep the shortcuts legible in plain text and highlight the keys in color.
func (s *screen) shortcuts(hint string) {
	hint = clip(hint, s.w)
	x, y := (s.w-width(hint))/2, s.h-1
	for word := range strings.SplitSeq(hint, " ") {
		ink := text
		switch word {
		case "←", "→", "↑", "↓", "↑↓", "←→", "Enter", "Space/Enter", "Tab", "Esc", "PgDn", "PgUp/Dn", "Ctrl+U",
			"?", "/", "a", "p", "q", "r", "s", "u", "v", "2", "m", "o", "d", "Shift+Tab", "PgUp/PgDn":
			ink = cyan
		}
		s.put(x, y, word, ink, inset, ink == cyan)
		x += width(word) + 1
	}
}

func (s *screen) fill(y int, c color) {
	s.put(0, y, strings.Repeat(" ", s.w), text, c, false)
}

func (s *screen) frame(x, y, w, h int, title string, edge, back color) {
	bar := strings.Repeat("─", w-2)
	s.put(x, y, "╭"+bar+"╮", edge, bg, false)
	if title != "" {
		s.caption(x+2, y, clip(title, w-6), edge, text, false)
	}
	for j := 1; j < h-1; j++ {
		s.put(x, y+j, "│"+strings.Repeat(" ", w-2)+"│", edge, back, false)
	}
	s.put(x, y+h-1, "╰"+bar+"╯", edge, bg, false)
}

// A caption interrupts the top or bottom rule without consuming a content row.
func (s *screen) caption(x, y int, label string, edge, ink color, bottom bool) {
	left, right := "┐", "┌"
	if bottom {
		left, right = "┘", "└"
	}
	s.put(x, y, left, edge, bg, false)
	s.put(x+1, y, label, ink, bg, true)
	s.put(x+1+width(label), y, right, edge, bg, false)
}

// Place a whole shortcut on the right of a panel border, leaving a gap
// before the next caption. A hidden control has no mouse target.
func (s *screen) borderKey(left, right, y int, key, label string, edge color, active bool) int {
	value := key + " " + label
	x := right - width(value) - 2
	if x < left {
		return right
	}
	ink := text
	if active {
		ink = amber
	}
	s.caption(x, y, value, edge, ink, false)
	s.put(x+1, y, key, cyan, bg, true)
	s.target(x, y, right-x, 1, "key", 0, key)
	return x - 1
}

func (s *screen) footer(right, y int, label string, edge color) {
	s.caption(right-2-width(label), y, label, edge, cyan, true)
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
