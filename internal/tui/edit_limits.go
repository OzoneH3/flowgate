package tui

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"flowgate/internal/identity"
	"flowgate/internal/uploadshape"
)

var zones = [...]string{"", "internet", "local"}

var zoneLabels = [...]string{"All networks", "Internet", "Local"}

func (m *model) shapingTarget(row appRow, now time.Time) bool {
	if !m.canShape || m.readOnly || m.limits.version == 0 || m.limits.byApp == nil || m.limits.status == "Unavailable" ||
		m.limits.status == "Waiting for interface" || m.limits.status == "Unsupported" || !m.limits.sampled.IsZero() && now.Sub(m.limits.sampled) > 5*time.Second {
		return false
	}
	if m.demo {
		return true
	}
	for _, capability := range []string{"experimental-native-upload-v1", "experimental-native-download-v1", "experimental-traffic-priority-v1",
		"experimental-zone-shaping-v1", "saved-shaping-settings-v1"} {
		if !m.has(capability) {
			return false
		}
	}
	a := row.app
	if a.Key == "" || a.Revision == "" || a.Executable == "" || a.Hosted != nil || row.sockets == 0 && !row.wineSetting {
		return false
	}
	if a.Kind == "native" {
		return true
	}
	if a.Kind != "wine" || a.Prefix == "" || !m.has("experimental-wine-tcp-shaping-v1") {
		return false
	}
	if row.wineSetting && m.has("wine-shaping-targets-v1") && a.Key == identity.ApplicationKey(row.uid, a) {
		return true
	}
	for _, r := range m.inventory {
		f := r.Filter
		if !r.IsWineConsent() && r.Preset == nil && !r.NetworkEndpoint && !f.AllPrograms && !f.AllUIDs &&
			f.UID == row.uid && f.Application == a.Key && f.Revision == a.Revision && identity.IsPEExecutable(r.Executable) && r.Executable == a.KeyPath() {
			return true
		}
	}
	return false
}

func normalizedCap(c uploadshape.Cap) uploadshape.Cap {
	if c.Scope == "all" {
		c.Scope = ""
	}
	if c.Scope == "" && c.TrafficPriority == "normal" {
		c.TrafficPriority = ""
	}
	return c
}

func (e *editor) matchesCap(c uploadshape.Cap) bool {
	return c.Application == e.app.Key && c.UID == e.uid && normalizedCap(c).Scope == zones[e.zone]
}

func (e *editor) currentCap() uploadshape.Cap {
	for _, c := range e.config.Caps {
		if e.matchesCap(c) {
			return normalizedCap(c)
		}
	}
	return uploadshape.Cap{UID: e.uid, Application: e.app.Key, Scope: zones[e.zone]}
}

func (e *editor) current() string {
	if e.rule() {
		if e.old.ID == "" {
			return "unset"
		}
		if e.old.Disabled {
			return "disabled"
		}
		return e.old.Action
	}
	c := e.currentCap()
	switch e.column {
	case uploadField:
		return megabits(c.BitsPerSecond)
	case downloadField:
		return megabits(c.DownloadBitsPerSecond)
	default:
		if c.TrafficPriority != "" {
			return c.TrafficPriority
		}
		if e.zone != 0 {
			return "inherit"
		}
		return "normal"
	}
}

func (e *editor) resetValue() {
	if e.numeric() {
		e.rate = e.current()
		e.replace = true
		return
	}
	e.choices = []string{"low", "normal", "high"}
	if e.zone != 0 {
		e.choices = append(e.choices, "inherit")
	}
	e.index = max(0, slices.Index(e.choices, e.current()))
}

func (e *editor) numberKey(key string) {
	switch key {
	case "backspace":
		if len(e.rate) > 0 {
			e.rate = e.rate[:len(e.rate)-1]
		}
	case "clear":
		e.rate = ""
	default:
		if len(key) != 1 || (key[0] < '0' || key[0] > '9') && key != "." {
			return
		}
		if e.replace {
			e.rate = ""
		}
		if len(e.rate) < 14 {
			e.rate += key
		}
	}
	e.replace = false
}

func parseRate(s string) (uint64, error) {
	// Parse decimal Mbit/s exactly, down to a single bit/s.
	bad := fmt.Errorf("Use 1–1000 Mbit/s, up to 6 decimals, or 0 to clear")
	whole, part, point := strings.Cut(s, ".")
	if whole == "" || len(whole) > 4 || len(part) > 6 || point && part == "" {
		return 0, bad
	}
	n, err := strconv.ParseUint(whole+part+strings.Repeat("0", 6-len(part)), 10, 64)
	if err != nil || !validLimit(n) {
		return 0, bad
	}
	return n, nil
}

// The daemon API replaces the complete active config. Carry both budgets,
// other settings and all other UID/application/scope tuples forward. The
// daemon retains saved-only settings separately under schema 4. An unchanged
// value (including equivalent decimal rates) needs no write.
func (e *editor) shapeRequest() (*uploadshape.Config, error) {
	old := e.currentCap()
	next := old
	if e.numeric() {
		n, err := parseRate(e.rate)
		if err != nil {
			return nil, err
		}
		if e.column == uploadField {
			next.BitsPerSecond = n
		} else {
			next.DownloadBitsPerSecond = n
		}
	} else {
		next.TrafficPriority = e.next()
		if e.next() == "inherit" || e.zone == 0 && e.next() == "normal" {
			next.TrafficPriority = ""
		}
	}
	if next == old {
		return nil, nil
	}
	cfg := e.config
	cfg.Caps = []uploadshape.Cap{}
	for _, c := range e.config.Caps {
		if !e.matchesCap(c) && !c.StoredOnly {
			cfg.Caps = append(cfg.Caps, normalizedCap(c))
		}
	}
	if next.StoredOnly {
		cfg.StoredEdit = &next
	} else if next.BitsPerSecond != 0 || next.DownloadBitsPerSecond != 0 || next.TrafficPriority != "" {
		cfg.Caps = append(cfg.Caps, next)
	}
	cfg.Enabled = len(cfg.Caps) > 0 || cfg.DownloadBudget != 0 || cfg.UploadBudget != 0
	return &cfg, nil
}

func (e *editor) desiredCaps() []uploadshape.Cap {
	q := e.request.UploadConfig
	caps := slices.Clone(q.Caps)
	for _, c := range e.config.Caps {
		if c.StoredOnly && !e.matchesCap(c) {
			caps = append(caps, c)
		}
	}
	if c := q.StoredEdit; c != nil && (c.TrafficPriority != "" || c.BitsPerSecond != 0 || c.DownloadBitsPerSecond != 0) {
		caps = append(caps, *c)
	}
	return caps
}

func (e *editor) acceptedConfig(s *uploadshape.Snapshot) bool {
	want := e.request.UploadConfig
	if s == nil || s.Version != e.version+1 || s.Enabled != want.Enabled || s.DownloadBudget != want.DownloadBudget || s.UploadBudget != want.UploadBudget {
		return false
	}
	caps := e.desiredCaps()
	if len(s.Caps) != len(caps) {
		return false
	}
	keys := make(map[uploadshape.Cap]bool, len(caps))
	for _, c := range caps {
		keys[normalizedCap(c)] = true
	}
	for _, c := range s.Caps {
		c = normalizedCap(c)
		if !keys[c] {
			return false
		}
		delete(keys, c)
	}
	return len(keys) == 0
}
