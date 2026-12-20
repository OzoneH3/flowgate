package tui

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"flowgate/internal/daemon"
	"flowgate/internal/uploadshape"
)

// These are the controller's configured settings, not measured throughput
// or a claim that a particular socket has a verified binding.
type limitSupport struct {
	wine                                    bool
	available, download, priority, coverage bool
}

type limitKey struct {
	uid uint32
	app string
}

type limitView struct {
	validFor              time.Duration
	config                uploadshape.Config
	support               limitSupport
	since, next, sampled  time.Time
	version               uint64
	status, budget, known string
	byApp                 map[limitKey]*appLimits
}

type appLimits struct {
	priorities           []uploadshape.Enforcement
	reporting, expired   bool
	enforcement          []uploadshape.Enforcement
	all, internet, local uploadshape.Cap
}

func (v *limitView) configure(r daemon.Response, now time.Time) {
	admin := r.Permissions != nil && r.Permissions.Role == "administrator"
	s := limitSupport{
		wine:      slices.Contains(r.Capabilities, "experimental-wine-tcp-shaping-v1"),
		available: admin && slices.Contains(r.Capabilities, "experimental-native-upload-v1"),
		download:  slices.Contains(r.Capabilities, "experimental-native-download-v1"),
		priority:  slices.Contains(r.Capabilities, "experimental-traffic-priority-v1"),
		coverage:  slices.Contains(r.Capabilities, "shaping-enforcement-v1"),
	}
	if v.support != s || v.since.IsZero() {
		*v = limitView{support: s, since: now, status: "Loading"}
		if !s.available {
			v.status = "Unavailable"
			if !admin {
				v.status = "Admin access required"
			}
		}
	}
}

// A reconnect or a change of authorization invalidates requests already
// in flight, even if the daemon has not restarted.
func (v *limitView) accept(res result, now time.Time) {
	if !v.support.available || res.started.Before(v.since) {
		return
	}
	r := res.reply
	s := r.UploadShaping
	if res.err != nil || r.ErrorCode != "" || r.Error != "" || r.Version != 1 || r.Stopping ||
		r.Generation != res.query.Generation || now.Sub(res.started) > 4*time.Second ||
		s == nil || s.Version == 0 || s.Version < v.version || !v.project(s) {
		v.byApp, v.status = nil, "Unavailable"
		return
	}
	v.sampled, v.version = res.started, s.Version
}

func (v *limitView) project(s *uploadshape.Snapshot) bool {
	switch s.Status {
	case "Active", "Partial", "Applying", "Disabled", "Unsupported":
	default:
		return false
	}
	if len(s.Caps) > uploadshape.MaxStoredCaps+3*uploadshape.MaxCaps {
		return false
	}
	apps := make(map[limitKey]*appLimits)
	for _, c := range s.Caps {
		key := limitKey{c.UID, c.Application}
		if key.app == "" {
			return false
		}
		if apps[key] == nil {
			apps[key] = &appLimits{}
		}
		a := apps[key]
		var dest *uploadshape.Cap
		switch c.Scope {
		case "", "all":
			dest = &a.all
		case "internet":
			dest = &a.internet
		case "local":
			dest = &a.local
		default:
			return false
		}
		if dest.Application != "" || (c.BitsPerSecond == 0 && c.DownloadBitsPerSecond == 0 && c.TrafficPriority == "") ||
			!validLimit(c.BitsPerSecond) || !validLimit(c.DownloadBitsPerSecond) ||
			(c.TrafficPriority != "" && c.TrafficPriority != "normal" && c.TrafficPriority != "low" && c.TrafficPriority != "high") {
			return false
		}
		*dest = c
	}
	v.byApp = apps
	v.known = ""
	if r := s.Enforcement; r != nil && r.Version == 1 {
		switch r.CurrentState {
		case "Disabled", "Applying", "Discovering", "Idle", "Partial", "Unavailable", "Error", "Recovering", "Unknown":
			v.known = r.CurrentState
		case "Active":
			v.known = "Unknown"
			if s.Enabled && s.Version == s.AppliedVersion && !s.CoverageExpired && r.ValidMS > 0 {
				active, consistent := false, true
				for _, group := range [][]uploadshape.Enforcement{r.Rows, r.Priorities} {
					for _, e := range group {
						if e.State == "Idle" {
							continue
						}
						active = true
						if e.State != "Active" || e.Covered <= 0 || e.Covered != e.Eligible || e.Pending != 0 || e.Outside != 0 || e.Unsupported != 0 {
							consistent = false
						}
					}
				}
				if active && consistent {
					v.known = "Active"
				}
			}
		}
	}
	v.attachCoverage(s)
	v.config = uploadshape.Config{Schema: 4, Enabled: s.Enabled, UploadBudget: s.UploadBudget, DownloadBudget: s.DownloadBudget, Caps: slices.Clone(s.Caps)}
	switch {
	case s.InterfacePending:
		v.status = "Waiting for interface"
	case s.Status == "Unsupported":
		v.status = "Unsupported"
	case s.Recovering:
		v.status = "Recovering"
		if s.RecoveryAttempts > 0 {
			v.status += " · attempt " + strconv.Itoa(s.RecoveryAttempts)
		}
	case s.Status == "Applying" || s.Enabled && s.AppliedVersion != s.Version:
		v.status = "Pending"
	case !s.Enabled || s.Status == "Disabled":
		v.status = "Disabled"
	default:
		v.status = "Configured"
	}
	switch {
	case s.UploadBudget > 0 && s.DownloadBudget > 0:
		v.budget = "UL+DL budget"
	case s.UploadBudget > 0:
		v.budget = "UL budget"
	case s.DownloadBudget > 0:
		v.budget = "DL budget"
	default:
		v.budget = "No budget"
	}
	return true
}

func validLimit(bits uint64) bool {
	return bits == 0 || bits >= 1_000_000 && bits <= 1_000_000_000
}

func (v *limitView) lookup(row *appRow, now time.Time) (*appLimits, string) {
	if row.app.Key == "" || row.app.Revision == "" || row.app.Executable == "" {
		return nil, "No live identity"
	}
	if v.byApp == nil {
		return nil, v.status
	}
	if !v.sampled.IsZero() && now.Sub(v.sampled) > 5*time.Second {
		return nil, "Status expired"
	}
	if l := v.byApp[limitKey{row.uid, row.app.Key}]; l != nil {
		rowLimits := *l
		rowLimits.expired = now.Sub(v.sampled) >= v.validFor
		return &rowLimits, v.status
	}
	wine := row.app.Kind == "wine" && row.wineSetting && v.support.wine
	if row.app.Kind == "wine" && !v.support.wine {
		return nil, "Wine observer unavailable"
	}
	if row.app.Kind != "native" && !wine || row.app.Hosted != nil || v.status == "Unsupported" || v.status == "Waiting for interface" {
		return nil, "Unavailable"
	}
	return &appLimits{}, v.status
}

func megabits(bits uint64) string {
	return strconv.FormatFloat(float64(bits)/1_000_000, 'f', -1, 64)
}

// A plus is independent for each column. A local upload cap, for example,
// does not imply a local download limit or a priority override.
func limitLabel(bits uint64, zoned bool, w int) string {
	if bits == 0 {
		if zoned {
			return "Zone"
		}
		return "Off"
	}
	suffix := "M"
	if zoned {
		suffix += "+"
	}
	n := megabits(bits)
	if len(n)+len(suffix) > w {
		rounded := (bits + 500_000) / 1_000_000
		if rounded == 1000 {
			return "~1G" + suffix[1:]
		}
		n = "~" + strconv.FormatUint(rounded, 10)
	}
	return n + suffix
}

func priorityLabel(p string) (string, color) {
	switch p {
	case "high":
		return "High", lime
	case "low":
		return "Low", amber
	default:
		return "Normal", muted
	}
}

func (a *appLimits) labels(s limitSupport, w int) (priority, up, down string, ink color) {
	if a == nil {
		return "?", "?", "?", muted
	}
	priority, down, ink = "?", "?", muted
	if s.priority {
		priority, ink = priorityLabel(a.all.TrafficPriority)
		priority = priority[:1]
		if a.internet.TrafficPriority != "" || a.local.TrafficPriority != "" {
			priority += "+"
		}
	}
	up = a.label("upload", a.all.BitsPerSecond, a.internet.BitsPerSecond != 0 || a.local.BitsPerSecond != 0, w)
	if s.download {
		down = a.label("download", a.all.DownloadBitsPerSecond, a.internet.DownloadBitsPerSecond != 0 || a.local.DownloadBitsPerSecond != 0, w)
	}
	return
}

func limitInk(value string, ink color) color {
	if strings.HasSuffix(value, "!") || strings.HasSuffix(value, "…") {
		return amber
	}
	if value == "Off" || value == "?" {
		return muted
	}
	return ink
}
