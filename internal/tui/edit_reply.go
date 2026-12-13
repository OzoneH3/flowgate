package tui

import (
	"fmt"
	"time"

	"flowgate/internal/daemon"
	"flowgate/internal/policy"
)

func (e *editor) previewRequest() daemon.Request {
	q := daemon.Request{Version: 1, Generation: e.generation}
	if e.old.ID == "" {
		q.Operation = "observed-rule-preview"
		q.ObservedTarget = &e.target
		q.ObservedDraft = &daemon.ObservedDraft{TargetScope: "application", ApplicationPolicy: true,
			Direction: e.direction(), Protocol: "*", Action: e.next(), RemoteAddress: "*",
			LocalPort: new(uint16), RemotePort: new(uint16), Expires: new(time.Time)}
		return q
	}
	r := e.old
	r.Filter = policy.CanonicalFilter(r.Filter)
	r.Disabled = e.next() == "disabled"
	if !r.Disabled {
		r.Action = e.next()
	}
	q.Operation, q.ID, q.Rule, q.ExpectedVersion = "rule-preview", r.ID, &r, &e.old.Version
	return q
}

func (e *editor) acceptPreview(r daemon.Response, now time.Time) bool {
	if e.old.ID != "" {
		want := *e.request.Rule
		want.Version++
		want.Schema = 2
		if r.SavedRule == nil || !sameRule(want, *r.SavedRule) || r.ScopePreview == "" {
			return false
		}
		e.preview, e.summary = *r.SavedRule, r.ScopePreview
	} else {
		p := r.ObservedPreview
		if p == nil || p.Token == "" || p.ScopePreview == "" || p.Replaces != nil || !p.ExpiresAt.After(now) ||
			!sameApplication(e.app, p.Application) || p.ProcessID != e.target.ProcessID || p.PrincipalUID != e.uid {
			return false
		}
		f := policy.Filter{UID: e.uid, Application: e.app.Key, Revision: e.app.Revision, Direction: e.direction(), Protocol: "*", RemoteAddress: "*"}
		v := p.Rule
		if !ordinary(v) || v.Filter != f || v.Version != 1 || v.Schema != 2 || v.ID == "" || v.Executable != e.app.KeyPath() || v.Action != e.next() || v.Disabled || !v.Expires.IsZero() {
			return false
		}
		e.token, e.until, e.summary, e.preview = p.Token, p.ExpiresAt, p.ScopePreview, v
	}
	e.stage, e.offset = reviewing, 0
	return true
}

func (m *model) acceptEdit(v result, now time.Time) {
	e, q, r := m.editor, v.query, v.reply
	// A cancelled preview can finish after a new form has opened. Match the
	// actual local request (including its unique draft pointer), not just an ID.
	if e == nil || q.Generation != e.generation || q.Operation != e.request.Operation ||
		q.Rule != e.request.Rule || q.ObservedDraft != e.request.ObservedDraft || q.UploadConfig != e.request.UploadConfig {
		return
	}
	trusted := m.live && !r.ReadOnly && !r.Stopping && r.Version == 1 && q.Generation == m.generation && r.Generation == m.generation
	if e.stage == previewing {
		if trusted && v.err == nil && r.Error == "" && r.ErrorCode == "" && e.acceptPreview(r, now) {
			return
		}
		e.stage = drafting
		e.status = "Preview unavailable or scope changed · no edit sent"
		if trusted && r.Error != "" {
			e.status = "Preview refused · " + r.Error
		}
		return
	}
	if e.stage != writing {
		return
	}
	m.editor = nil
	m.note = unknownEdit
	if !trusted || r.ErrorCode == "snapshot_unavailable" {
		return
	}
	if r.Error != "" && r.SavedRule == nil && r.UploadShaping == nil {
		m.note = "Save refused · " + r.Error
		return
	}
	if v.err != nil || r.ErrorCode != "" || r.Error != "" || r.Replayed {
		return
	}
	if q.MutationID != "" {
		receipt := r.MutationReceipt
		if receipt == nil || receipt.State != "completed" || receipt.ID != q.MutationID || receipt.Operation != q.Operation {
			return
		}
	}
	if e.rule() {
		if r.SavedRule == nil || !sameRule(e.preview, *r.SavedRule) {
			return
		}
		m.note = fmt.Sprintf("Saved %s · %s · %s", fieldNames[e.column], e.name, e.next())
	} else {
		if !e.acceptedConfig(r.UploadShaping) {
			return
		}
		m.limits.accept(v, now)
		// A status read started before this reply may carry the old config.
		m.limits.since = now
		m.limits.next = time.Time{}
		m.filterApps()
		state := "binding unverified"
		if e.currentCap().StoredOnly {
			state = "saved only"
		}
		m.note = fmt.Sprintf("Saved %s · %s · %s · %s", fieldNames[e.column], e.name, zoneLabels[e.zone], state)
	}
}
