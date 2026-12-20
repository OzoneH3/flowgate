package tui

import (
	"fmt"
	"strings"
	"time"

	"flowgate/internal/uploadshape"
)

// Only authenticated snapshots contain the optional per-direction report.
// Match by the same UID, application key and scope as the limiter editor.
func (v *limitView) attachCoverage(s *uploadshape.Snapshot) {
	r := s.Enforcement
	if r == nil || r.Version != 1 {
		return
	}
	for _, a := range v.byApp {
		a.reporting = true
	}
	for _, e := range r.Rows {
		a := v.byApp[limitKey{e.UID, e.Application}]
		if a == nil {
			continue
		}
		c := a.all
		switch e.Scope {
		case "internet":
			c = a.internet
		case "local":
			c = a.local
		case "", "all":
		default:
			continue
		}
		rate := c.BitsPerSecond
		if e.Direction == "download" {
			rate = c.DownloadBitsPerSecond
		} else if e.Direction != "upload" {
			continue
		}
		if rate == 0 || rate != e.Configured {
			continue
		}
		if e.State == "Active" && (s.Version != s.AppliedVersion || !s.Enabled || s.CoverageExpired || e.Covered <= 0 || e.Eligible != e.Covered || e.Unsupported != 0 || e.Pending != 0 || e.Outside != 0 || e.Effective == 0 || e.Effective > rate) {
			e.State = "Unknown"
		}
		a.enforcement = append(a.enforcement, e)
	}
	for _, e := range r.Priorities {
		a := v.byApp[limitKey{e.UID, e.Application}]
		if a == nil {
			continue
		}
		budget := s.UploadBudget
		if e.Direction == "download" {
			budget = s.DownloadBudget
		} else if e.Direction != "upload" {
			continue
		}
		if budget == 0 || e.Configured != budget {
			continue
		}
		if e.State == "Active" && (!s.Enabled || s.AppliedVersion != s.Version || s.CoverageExpired || e.Covered <= 0 || e.Covered != e.Eligible || e.Unsupported != 0 || e.Outside != 0 || e.Pending != 0 || e.Effective == 0 || e.Effective > budget) {
			e.State = "Unknown"
		}
		a.priorities = append(a.priorities, e)
	}
	v.validFor = time.Duration(max(0, min(r.ValidMS, 1000))) * time.Millisecond
}
func (a *appLimits) indicator(dir string) string {
	if !a.reporting {
		return ""
	}
	mark := ""
	seen := false
	for _, e := range a.enforcement {
		if e.Direction != dir {
			continue
		}
		seen = true
		switch e.State {
		case "Partial", "Error", "Unavailable":
			return "!"
		case "Applying":
			mark = "…"
		case "Active":
			if a.expired && mark != "…" {
				mark = "?"
			}
		case "Idle":
			if mark == "" {
				mark = "·"
			}
		default:
			if mark != "…" {
				mark = "?"
			}
		}
	}
	if !seen {
		return "?"
	}
	return mark
}
func (a *appLimits) label(dir string, rate uint64, zoned bool, w int) string {
	if rate == 0 && !zoned {
		return "Off"
	}
	mark := a.indicator(dir)
	if mark != "" {
		w--
	}
	return limitLabel(rate, zoned, w) + mark
}
func (p *infoPanel) enforcement(a *appLimits, scope, dir string) {
	for _, e := range a.enforcement {
		if e.Scope != scope || e.Direction != dir {
			continue
		}
		state, ink := e.State, amber
		if state == "Active" {
			if a.expired {
				p.field("Enforcement", "Unknown · stale", muted)
				return
			}
			ink = lime
		}
		p.field("Enforcement", state, ink)
		if e.Effective > 0 && !a.expired {
			p.field("Ceiling", megabits(e.Effective)+" Mbit/s", text)
		}
		if e.Eligible > 0 && !a.expired {
			p.field("Sockets", fmt.Sprintf("%d/%d · %.1f%%", e.Covered, e.Eligible, 100*float64(e.Covered)/float64(e.Eligible)), ink)
		}
		if e.Pending > 0 && state == "Applying" {
			p.line(fmt.Sprintf("%d pending", e.Pending), ink)
		} else if e.Outside > 0 {
			p.line(fmt.Sprintf("%d outside %s limit", e.Outside, dir), ink)
		}
		if e.Reason != "" {
			p.line(strings.Join(strings.Fields(e.Reason), " "), muted)
		}
	}
}
