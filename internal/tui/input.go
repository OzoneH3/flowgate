package tui

import (
	"strings"
	"time"
)

type keyboard struct {
	escape string
	since  time.Time
	paste  bool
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
				case "\x1b[H", "\x1bOH":
					keys = append(keys, "home")
				case "\x1b[5~":
					keys = append(keys, "pgup")
				case "\x1b[6~":
					keys = append(keys, "pgdn")
				}
			}
			continue
		}
		if k.paste {
			continue
		}
		switch c {
		case 3, 'q', 'Q':
			keys = append(keys, "q")
		case '\r', '\n':
			keys = append(keys, "enter")
		case '\t':
			keys = append(keys, "tab")
		case 'h':
			keys = append(keys, "left")
		case 'j':
			keys = append(keys, "down")
		case 'k':
			keys = append(keys, "up")
		case 'l':
			keys = append(keys, "right")
		case 'p', 'P', '?', 'r', 'R', 'i', 'I':
			keys = append(keys, strings.ToLower(string(c)))
		}
	}
	return keys
}

func (m *model) key(key string, now time.Time, canConfirm bool) *submission {
	m.expire(now)
	if m.help {
		if key == "esc" || key == "?" {
			m.help = false
		}
		return nil
	}
	if key == "?" {
		m.help = true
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
	switch key {
	case "p":
		m.openCard(0)
	case "tab", "i", "right":
		if i := m.appIndex(); i >= 0 && !m.details {
			m.selected = m.apps[i].id
			m.hidePane = false
			m.paneFocus = !m.paneFocus || key == "right"
		}
	case "left":
		if !m.details {
			m.hidePane = !m.paneFocus
			m.paneFocus = false
		}
	case "pgup", "pgdn":
		if i := m.appIndex(); i >= 0 && !m.details {
			m.selected = m.apps[i].id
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
	case "home":
		m.paneScroll = 0
		if m.paneFocus {
			return nil
		}
		m.selected = ""
		m.scroll = 0
		m.details = false
	case "enter":
		if i := m.appIndex(); i >= 0 {
			m.paneFocus = false
			m.selected = m.apps[i].id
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
		} else if i := m.appIndex(); i >= 0 {
			m.selected = m.apps[max(0, min(i+d, len(m.apps)-1))].id
			m.paneScroll = 0
		}
	case "r":
		if m.demo {
			m.resetDemo(now)
		}
	}
	return nil
}
