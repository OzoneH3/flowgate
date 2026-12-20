package tui

import (
	"crypto/rand"
	"encoding/hex"
	"slices"
	"strings"
	"time"

	"flowgate/internal/daemon"
	"flowgate/internal/identity"
	"flowgate/internal/policy"
	"flowgate/internal/uploadshape"
)

type editStage int

const (
	drafting editStage = iota
	previewing
	writing
)
const unknownEdit = "Result unknown · no retry sent · check current settings"

type editor struct {
	stage                   editStage
	column                  field
	generation, rowID, name string
	uid                     uint32
	app                     identity.Application
	target                  daemon.ObservedTarget
	old, preview            policy.Rule
	config                  uploadshape.Config
	version                 uint64
	zone                    int
	choices                 []string
	index                   int
	rate                    string
	replace                 bool
	status                  string
	offset, last, step      int
	request                 daemon.Request
}

func (e *editor) rule() bool { return e.column == incomingField || e.column == outgoingField }

func (e *editor) direction() string {
	if e.column == incomingField {
		return "incoming"
	}
	return "outgoing"
}

func (e *editor) numeric() bool { return e.column == uploadField || e.column == downloadField }

func (e *editor) next() string {
	if e.numeric() {
		return e.rate
	}
	return e.choices[e.index]
}

func (m *model) editApp(a appRow, col field, now time.Time) {
	m.note = ""
	if m.readOnly || a.kind != applicationRow || col == rowField || !m.live || m.generation == "" {
		m.note = "Read-only · changes disabled"
		return
	}
	if a.app.Key == "" || a.app.Revision == "" || a.app.Executable == "" || a.app.Kind == "wine" && a.app.Prefix == "" {
		m.note = "No verified application target · check app details"
		return
	}
	e := &editor{column: col, generation: m.generation, rowID: a.id, name: a.name, uid: a.uid, app: a.app, target: a.target}
	if e.rule() {
		if a.saved == nil || !m.canRules {
			m.note = "Rule management unavailable"
			return
		}
		ref := a.saved.out.ApplicationRule
		if col == incomingField {
			ref = a.saved.in.ApplicationRule
		}
		if ref != nil {
			r, ok := m.ruleByID(ref.ID)
			if !ok || r.Filter.Direction != e.direction() || r.Filter.Application != a.app.Key || r.Filter.UID != a.uid || !r.MatchesApplication(a.app.Key, a.app.Revision, a.uid, a.app) {
				m.note = "Rule identity changed · refresh"
				return
			}
			e.old = r
		} else if !m.demo && (e.target.RowID == "" || e.target.ProcessID == "" ||
			!m.has(daemon.ObservedRuleCapability) || !m.has(daemon.ApplicationPolicyCapability) || !m.has(daemon.ObservedAnyProtocolCapability)) {
			m.note = "A verified live application row is required"
			return
		}
		m.startRule(e, now)
		return
	}
	if !m.shapingTarget(a, now) {
		switch {
		case !m.canShape:
			m.note = "Traffic settings require administrator access and a shaping controller"
		case a.app.Kind == "wine" && !m.has("experimental-wine-tcp-shaping-v1"):
			m.note = "Wine TCP observer unavailable · check runtime support"
		case a.app.Kind == "wine" && !a.wineSetting:
			m.note = "Waiting for verified Windows executable and prefix"
		default:
			m.note = "Traffic editing unavailable · check identity and controller status"
		}
		return
	}
	e.version, e.config = m.limits.version, m.limits.config
	e.resetValue()
	m.editor = e
}

func (m *model) editSaved(id string, now time.Time) {
	r, ok := m.ruleByID(id)
	if !ok {
		m.note = "Rule no longer available"
		return
	}
	col := incomingField
	if r.Filter.Direction == "outgoing" {
		col = outgoingField
	}
	e := &editor{generation: m.generation, column: col, name: inventoryName(r), uid: r.Filter.UID, old: r,
		app: identity.Application{Key: r.Filter.Application, Revision: r.Filter.Revision, Executable: r.Executable}}
	m.startRule(e, now)
}

func (m *model) startRule(e *editor, now time.Time) {
	m.note = ""
	if !m.canRules || m.readOnly {
		m.note = "Read-only · rule editing disabled"
		return
	}
	r := e.old
	if r.ID != "" {
		if !ordinary(r) {
			m.note = "Special or shared scope · use desktop rule review"
			return
		}
		if !r.Expires.IsZero() && !now.Before(r.Expires) {
			m.note = "Expired · review in the desktop"
			return
		}
	}
	e.choices = []string{"block", "allow"}
	if m.demo || m.has(daemon.StoredAskCapability) {
		e.choices = append(e.choices, "ask")
	}
	if r.ID != "" {
		e.choices = append(e.choices, "disabled")
		e.index = max(0, slices.Index(e.choices, e.current()))
	}
	m.editor = e
}

func ordinary(r policy.Rule) bool {
	f := r.Filter
	return !r.IsWineConsent() && r.Preset == nil && !r.NetworkEndpoint && f.WineReportedPrefix == "" &&
		!f.AllPrograms && !f.AllUIDs && f.Process.IsZero() && f.Application != "" && f.Revision != "" &&
		(f.Direction == "incoming" || f.Direction == "outgoing") && f.NetworkZone == "" &&
		!r.ShareWithRoot && r.RootApplication == "" && r.Executable != "" &&
		f.InterfaceName == "" && f.InterfaceIndex == 0 && f.LocalAddress == "" && f.PeerService == (policy.PeerService{}) &&
		!strings.HasPrefix(r.ID, policy.RememberOverlayIDPrefix)
}

// Pin both the selected row identity and the desired policy version across
// live updates. The daemon checks the target again when accepting a write.
func (m *model) validateEdit(now time.Time) {
	e := m.editor
	if e == nil || e.stage == writing {
		return
	}
	valid := m.live && !m.readOnly && e.generation == m.generation && e.generation != ""
	if e.rowID != "" {
		i := slices.IndexFunc(m.sourceApps, func(a appRow) bool { return a.id == e.rowID })
		if i < 0 {
			valid = false
		} else {
			row := m.sourceApps[i]
			valid = valid && row.uid == e.uid && sameApplication(e.app, row.app)
			if e.rule() && e.old.ID == "" {
				valid = valid && row.target == e.target
			} else if !e.rule() {
				valid = valid && m.shapingTarget(row, now)
			}
		}
	}
	if e.rule() {
		valid = valid && m.canRules
		if e.old.ID != "" {
			old, ok := m.ruleByID(e.old.ID)
			valid = valid && ok && sameRule(old, e.old) && (old.Expires.IsZero() || now.Before(old.Expires))
		}
	} else {
		valid = valid && m.canShape && m.limits.version == e.version
	}
	if !valid {
		m.editor = nil
		m.note = "Target, access or version changed · edit cancelled"
	}
}

func sameApplication(a, b identity.Application) bool {
	return a.Key == b.Key && a.Kind == b.Kind && a.Executable == b.Executable && a.KeyPath() == b.KeyPath() && a.Prefix == b.Prefix && a.Revision == b.Revision
}

func sameRule(a, b policy.Rule) bool {
	return a.ID == b.ID && a.Version == b.Version && a.Schema == b.Schema && a.Action == b.Action && a.Disabled == b.Disabled &&
		a.Filter == b.Filter && a.Priority == b.Priority && a.Executable == b.Executable && a.Expires.Equal(b.Expires) &&
		a.Created.Equal(b.Created) && a.RootApplication == b.RootApplication && a.ShareWithRoot == b.ShareWithRoot && a.NetworkEndpoint == b.NetworkEndpoint && a.Preset == nil && b.Preset == nil
}

func (m *model) saveEdit(q daemon.Request) *submission {
	if m.has(daemon.MutationReceiptCapability) {
		var token [16]byte
		rand.Read(token[:])
		q.MutationID = hex.EncodeToString(token[:])
	}
	e := m.editor
	e.stage, e.request = writing, q
	m.note = "Saving " + strings.ToLower(fieldNames[e.column]) + " · " + e.next()
	if !e.rule() {
		m.note += " · " + zoneLabels[e.zone]
	}
	m.note += " · " + e.name
	return &submission{request: q}
}

func (m *model) editKey(key string, now time.Time, canConfirm bool) *submission {
	e := m.editor
	if e.stage == writing {
		return nil
	}
	if key == "esc" {
		m.editor = nil
		m.note = "Edit cancelled"
		return nil
	}
	if e.stage == previewing {
		return nil
	}
	switch key {
	case "pgdn":
		e.offset = min(e.offset+e.step, e.last)
		return nil
	case "pgup":
		e.offset = max(0, e.offset-e.step)
		return nil
	}
	e.status = ""
	switch key {
	case "tab", "backtab":
		if !e.rule() {
			d := 1
			if key == "backtab" {
				d = -1
			}
			e.zone = (e.zone + len(zones) + d) % len(zones)
			e.resetValue()
		}
	case "enter":
		if !canConfirm {
			return nil
		}
		if e.rule() {
			if e.next() == e.current() {
				m.editor = nil
				m.note = fieldNames[e.column] + " unchanged · " + e.next()
				return nil
			}
			e.stage = previewing
			e.request = e.previewRequest()
			return &submission{request: e.request}
		}
		config, err := e.shapeRequest()
		if err != nil {
			e.status = err.Error()
			return nil
		}
		if config == nil {
			m.editor = nil
			m.note = fieldNames[e.column] + " unchanged · " + e.current() + " · " + zoneLabels[e.zone]
			return nil
		}
		return m.saveEdit(daemon.Request{Version: 1, Operation: "upload-configure", Generation: e.generation,
			ExpectedVersion: &e.version, UploadConfig: config})
	default:
		if e.numeric() {
			e.numberKey(key)
		} else {
			d := 0
			if key == "right" || key == "down" {
				d = 1
			}
			if key == "left" || key == "up" {
				d = -1
			}
			e.index = (e.index + len(e.choices) + d) % len(e.choices)
		}
	}
	return nil
}
