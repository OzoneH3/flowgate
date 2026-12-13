package tui

import (
	"fmt"
	"strings"
)

func (e *editor) editLines(w int) []string {
	var lines []string
	add := func(s string) { lines = append(lines, wrap(s, w)...) }
	add(fmt.Sprintf("%s · user %d", e.name, e.uid))
	add(e.app.Executable)
	if e.app.Prefix != "" {
		add("Wine prefix " + e.app.Prefix)
	}
	if e.rule() {
		if e.old.ID == "" {
			add("New persistent rule · " + e.direction() + " · TCP + UDP")
			add("All addresses, ports and networks")
		} else {
			add(fmt.Sprintf("%s · version %d · %s", e.old.ID, e.old.Version, ruleScope(statusRef(e.old, e.old.Created))))
		}
		add("Saving re-evaluates matching pending requests.")
		if e.next() == "block" {
			add("Block can close matching established TCP connections.")
		}
		if e.summary != "" && e.stage != drafting {
			add(e.summary)
		}
	} else {
		add("Scope · " + zoneLabels[e.zone])
		if e.currentCap().StoredOnly {
			add("Stored only · no active binding")
		}
		if e.app.Kind == "wine" {
			add("Wine shaping covers supported TCP sockets only.")
		}
		add(fmt.Sprintf("Budgets · ↑ %s Mbit/s · ↓ %s Mbit/s", megabits(e.config.UploadBudget), megabits(e.config.DownloadBudget)))
		if e.numeric() {
			add("1–1000 Mbit/s · 0 clears this limit")
			if e.zone != 0 {
				add("Clearing a zone restores its inherited limit.")
			}
		} else if e.config.UploadBudget == 0 && e.config.DownloadBudget == 0 {
			add("No traffic budget · priority will have no effect yet.")
		}
		add("Other settings and network scopes stay unchanged.")
	}
	return lines
}

func (s *screen) editView(m *model) bool {
	e := m.editor
	w := min(s.w, 100)
	x := (s.w - w) / 2
	title := fieldNames[e.column]
	hint := "← → choose   Enter preview   Esc cancel"
	if !e.rule() {
		hint = "← → change   Tab scope   Enter review   Esc cancel"
	}
	if e.numeric() {
		hint = "Type Mbit/s   Tab scope   Enter review   Esc cancel"
	}
	switch e.stage {
	case previewing:
		title += " · checking scope"
		hint = "Waiting for preview    Esc cancel"
	case reviewing:
		title += " · review"
		hint = "y save    Backspace change    Esc cancel"
	case writing:
		title += " · saving"
		hint = "Waiting for the daemon · no automatic retry"
	}
	lines := e.editLines(w - 6)
	h := min(s.h-3, len(lines)+6)
	y := 1 + (s.h-3-h)/2
	n := h - 6
	e.step = max(1, n-1)
	e.last = max(0, len(lines)-n)
	e.offset = min(e.offset, e.last)
	s.frame(x, y, w, h, title, cyan, bg)
	for i, line := range lines[e.offset:min(len(lines), e.offset+n)] {
		ink := text
		if e.offset+i == 0 {
			ink = lime
		}
		s.put(x+3, y+1+i, line, ink, bg, i+e.offset == 0)
	}
	if e.last > 0 {
		s.right(x+w-2, y+h-1, fmt.Sprintf(" PgUp/Dn %d–%d / %d ", e.offset+1, e.offset+n, len(lines)), cyan, bg, false)
	}
	s.put(x+3, y+h-4, "Current   "+e.current(), muted, bg, false)
	s.put(x+3, y+h-3, "Proposed", text, bg, true)
	v := e.next()
	if e.numeric() {
		v += " Mbit/s"
	}
	if e.stage == drafting && !e.numeric() {
		u := x + 13
		for i, opt := range e.choices {
			ink, back := text, panel
			if i == e.index {
				ink, back = inset, cyan
				opt = "[" + opt + "]"
			} else {
				opt = " " + opt + " "
			}
			s.put(u, y+h-3, opt, ink, back, true)
			s.target(u, y+h-3, len(opt), 1, "choice", i, "")
			u += len(opt) + 1
		}
	} else {
		s.put(x+13, y+h-3, " "+v+" ", inset, cyan, true)
	}
	note := "Only y on the review screen saves a change"
	if m.demo {
		note = "Offline demo · changes stay in this session"
	}
	if e.stage == reviewing && e.last > e.offset {
		note = "Read the full preview with PgDn before saving"
		hint = "↓ scroll    PgDn page    Esc cancel"
	}
	if e.status != "" {
		note = e.status
	}
	if e.stage == writing {
		note = "Saving " + strings.ToLower(fieldNames[e.column]) + "…"
	}
	s.center(s.h-2, note, amber)
	s.center(s.h-1, hint, text)
	return e.stage == reviewing && e.offset == e.last
}
