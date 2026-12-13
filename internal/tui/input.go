package tui

import (
	"strings"
	"time"
	"unicode/utf8"
)

type keyboard struct {
	escape  string
	since   time.Time
	paste   bool
	partial []byte
}

// Decode fragmented cursor keys. Bracketed paste, including embedded Enter
// and permission shortcuts, is discarded rather than interpreted as input.
func (k *keyboard) feed(data []byte, now time.Time) []string {
	var keys []string
	if k.escape != "" && now.Sub(k.since) > 80*time.Millisecond {
		if k.escape == "\x1b" && !k.paste {
			keys = append(keys, "esc")
		}
		k.escape = ""
	}
	for _, c := range data {
		if c == 27 {
			k.partial = nil
			k.escape = "\x1b"
			k.since = now
			continue
		}
		if k.escape != "" {
			k.escape += string(c)
			if k.escape == "\x1b[" || k.escape == "\x1bO" {
				continue
			}
			if len(k.escape) > 2 && len(k.escape) < 32 && c >= ' ' && c < '@' {
				continue
			}
			seq := k.escape
			k.escape = ""
			switch seq {
			case "\x1b[200~":
				k.paste = true
			case "\x1b[201~":
				k.paste = false
			default:
				if k.paste {
					continue
				}
				switch seq {
				case "\x1b[A", "\x1bOA":
					keys = append(keys, "up")
				case "\x1b[B", "\x1bOB":
					keys = append(keys, "down")
				case "\x1b[C", "\x1bOC":
					keys = append(keys, "right")
				case "\x1b[D", "\x1bOD":
					keys = append(keys, "left")
				case "\x1b[Z":
					keys = append(keys, "backtab")
				case "\x1b[H", "\x1bOH", "\x1b[1~":
					keys = append(keys, "home")
				case "\x1b[F", "\x1bOF", "\x1b[4~":
					keys = append(keys, "end")
				case "\x1b[5~":
					keys = append(keys, "pgup")
				case "\x1b[6~":
					keys = append(keys, "pgdn")
				default:
					if strings.HasPrefix(seq, "\x1b[<") && strings.HasSuffix(seq, "M") {
						keys = append(keys, "mouse:"+seq[3:len(seq)-1])
					}
				}
			}
			continue
		}
		if k.paste {
			continue
		}
		if c >= 128 {
			k.partial = append(k.partial, c)
			if utf8.FullRune(k.partial) {
				if r, _ := utf8.DecodeRune(k.partial); r != utf8.RuneError {
					keys = append(keys, string(r))
				}
				k.partial = nil
			}
			continue
		}
		k.partial = nil
		switch c {
		case 3:
			keys = append(keys, "quit")
		case 8, 127:
			keys = append(keys, "backspace")
		case 21:
			keys = append(keys, "clear")
		case '\r', '\n':
			keys = append(keys, "enter")
		case '\t':
			keys = append(keys, "tab")
		default:
			if c >= ' ' {
				keys = append(keys, string(c))
			}
		}
	}
	return keys
}

func (m *model) key(key string, now time.Time, canConfirm bool) *submission {
	m.lastClick = target{}
	editing := m.editor != nil
	m.expire(now)
	if editing && m.editor == nil {
		// The key was meant for an editor that just lost its target.
		return nil
	}
	if m.searching {
		m.searchKey(key)
		return nil
	}
	switch key {
	case "h":
		key = "left"
	case "j":
		key = "down"
	case "k":
		key = "up"
	case "l":
		key = "right"
	case "P", "I", "R", "A", "T":
		key = strings.ToLower(key)
	}
	if m.editor != nil {
		return m.editKey(key, now, canConfirm)
	}
	if m.help {
		switch key {
		case "esc", "?":
			m.help = false
		case "up", "pgup":
			m.helpOffset = max(0, m.helpOffset-1)
		case "down", "pgdn":
			m.helpOffset++
		}
		return nil
	}
	if key == "?" {
		m.help = true
		m.helpOffset = 0
		m.choice = 0
		return nil
	}
	if !m.live || m.sending != nil {
		return nil
	}
	if m.card != nil {
		switch key {
		case "esc", "p":
			m.closeCard()
		case "tab":
			m.openCard(m.cardIndex() + 1)
		case "backtab":
			m.openCard(m.cardIndex() - 1)
		case "left", "up":
			m.choice = (m.choice + 2) % 3
		case "right", "down":
			m.choice = (m.choice + 1) % 3
		case "enter":
			if m.choice == 0 {
				if i := m.cardIndex(); i >= 0 && len(m.pending) > 1 {
					m.openCard(i + 1)
				} else {
					m.closeCard()
				}
			} else if canConfirm {
				return m.submit(now)
			}
		}
		return nil
	}
	if m.navKey(key, now) {
		return nil
	}
	switch key {
	case "tab", "backtab", "i":
		if row := m.currentRow(); row != nil && !m.details {
			m.toggleInfo(row)
		}
	case "pgup", "pgdn":
		if row := m.currentRow(); row != nil && !m.details {
			m.selected = row.id
			m.hidePane, m.paneFocus = false, true
			if key == "pgdn" {
				m.paneScroll += m.panePage
			} else {
				m.paneScroll = max(0, m.paneScroll-m.panePage)
			}
		}
	case "esc":
		if m.paneFocus {
			m.paneFocus = false
			return nil
		}
		if m.details {
			m.details = false
			return nil
		}
		m.selected = ""
		m.paneScroll = 0
		m.note = ""
	case "home", "end":
		m.paneScroll = 0
		if m.paneFocus {
			if key == "end" {
				m.paneScroll = m.paneLast
			}
			return nil
		}
		m.column = 0
		if len(m.tree.rows) > 0 {
			i := 0
			if key == "end" {
				i = len(m.tree.rows) - 1
			}
			m.selected = m.tree.rows[i].id
		}
		m.scroll = 0
		m.details = false
	case "enter":
		if row := m.currentRow(); row != nil {
			if row.expandable() && !m.details {
				m.toggleGroup(row)
				return nil
			}
			if row.kind == inactiveRow {
				m.toggleInfo(row)
				return nil
			}
			m.paneFocus = false
			m.selected = row.id
			m.details = !m.details
			m.scroll = 0
		}
	case "up", "down":
		d := 1
		if key == "up" {
			d = -1
		}
		if m.details {
			m.scroll = max(0, m.scroll+d)
		} else if m.paneFocus {
			m.paneScroll = max(0, m.paneScroll+d)
		} else if i := m.rowIndex(); i >= 0 {
			row := m.tree.rows[max(0, min(i+d, len(m.tree.rows)-1))]
			m.selected = row.id
			if row.kind != applicationRow || row.app.Key == "" {
				m.column = rowField
			}
			m.paneScroll = 0
		}
	}
	return nil
}
