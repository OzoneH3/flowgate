package tui

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"flowgate/internal/daemon"
	"flowgate/internal/identity"
	"flowgate/internal/policy"
	"flowgate/internal/uploadshape"
)

func runEditKeys(t *testing.T, m *model, now time.Time, keys ...string) *submission {
	t.Helper()
	var sent *submission
	for _, k := range keys {
		_, can := m.render(130, 42, now)
		if q := m.key(k, now, can); q != nil {
			if sent != nil {
				t.Fatal("multiple submissions")
			}
			sent = q
		}
	}
	return sent
}

func TestEditRuleOverPrivateSocket(t *testing.T) {
	uid := uint32(os.Getuid())
	now := time.Now()
	a, r := liveFixture(now, uid)
	r.Executable = a.Processes["pid"].Application.Executable
	r.Filter.RemoteAddress = "*"
	r.Created = now.Add(-time.Hour)
	r.Priority = 42
	other := r
	other.ID, other.Filter.Direction, other.Action = "other", "incoming", "block"
	e := daemon.New(time.Minute)
	e.Mode = "isolated-lab"
	e.Activity = func() identity.ActivitySnapshot { return a }
	saves := make(chan []policy.Rule, 2)
	e.SaveRules = func(rs []policy.Rule) error { saves <- slices.Clone(rs); return nil }
	if err := e.SetRules([]policy.Rule{r, other}); err != nil {
		t.Fatal(err)
	}
	socket := testSocket(t, e)
	call := func(q daemon.Request) daemon.Response {
		t.Helper()
		v, err := daemon.Call(socket, q)
		if err != nil {
			t.Fatalf("%s %v", q.Operation, err)
		}
		return v
	}
	var m model
	list := daemon.Request{Version: 1, Operation: "list"}
	m.update(call(list), now)
	preview := runEditKeys(t, &m, now, "right", "right", "right", "right", "right", "enter", "left", "enter")
	if preview == nil || preview.request.Operation != "rule-preview" || len(saves) != 0 {
		t.Fatal(m.note, m.editor)
	}
	checked := result{query: preview.request, reply: call(preview.request)}
	if len(saves) != 0 || runEditKeys(t, &m, now, "enter", "y") != nil {
		t.Fatal("saved before checking preview")
	}
	c := newClient(socket)
	c.apply(&m, checked, now)
	if m.editor == nil || m.editor.stage != writing || m.acceptEdit(checked, now) != nil || runEditKeys(t, &m, now, "enter") != nil {
		t.Fatal("expected one write from the matching preview")
	}
	var saved result
	select {
	case saved = <-c.results:
	case <-time.After(5 * time.Second):
		t.Fatal("preview was not followed by save")
	}
	if q := saved.query; q.Operation != "rule-save" || q.ID != r.ID || *q.ExpectedVersion != r.Version {
		t.Fatal("bad write target")
	}
	m.acceptEdit(saved, now)
	if !strings.HasPrefix(m.note, "Saved ") || len(saves) != 1 {
		t.Fatal(m.note, len(saves))
	}
	v := <-saves
	if len(v) != 2 || v[0].Action != "block" || v[0].Version != 2 || v[0].Filter != r.Filter || v[0].Priority != 42 || !sameRule(v[1], other) {
		t.Fatalf("changed scope or sibling: %+v", v)
	}
	m.update(call(list), now)
	if label, _ := m.apps[0].saved.label(false, true); label != "Block" {
		t.Fatal(label)
	}
	m.readOnly = true
	m.update(call(list), now)
	runEditKeys(t, &m, now, "2", "enter", "right", "enter")
	if m.editor != nil || len(saves) > 0 {
		t.Fatal("read-only rule edit")
	}
}

func testSocket(t *testing.T, e *daemon.Engine) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "tui-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "c")
	l, err := daemon.Serve(path, e, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return path
}

type shapingLab struct {
	uploadshape.Service
	sync.Mutex
	s     uploadshape.Snapshot
	calls int
}

func (l *shapingLab) Snapshot() uploadshape.Snapshot { l.Lock(); defer l.Unlock(); return l.s }

func (l *shapingLab) HasWineResolver() bool { return false }

func (l *shapingLab) Configure(version uint64, c uploadshape.Config) (uploadshape.Snapshot, error) {
	l.Lock()
	defer l.Unlock()
	l.calls++
	if version != l.s.Version || c.Schema != 4 || c.StoredEdit != nil {
		return uploadshape.Snapshot{}, errors.New("stale_version")
	}
	l.s.Version++
	l.s.Enabled = c.Enabled
	l.s.UploadBudget, l.s.DownloadBudget = c.UploadBudget, c.DownloadBudget
	l.s.Caps = slices.Clone(c.Caps)
	l.s.Status = "Applying"
	return l.s, nil
}

func TestLimitWriteOverPrivateSocket(t *testing.T) {
	uid := uint32(os.Getuid())
	now := time.Now()
	a, r := liveFixture(now, uid)
	key := r.Filter.Application
	entry := uploadshape.Cap{UID: uid, Application: key, BitsPerSecond: 5_000_000, DownloadBitsPerSecond: 7_000_000, TrafficPriority: "high"}
	zone := entry
	zone.Scope = "local"
	sibling := entry
	sibling.UID++
	lab := &shapingLab{s: uploadshape.Snapshot{Enabled: true, Status: "Active", Version: 3, AppliedVersion: 3, UploadBudget: 80_000_000, DownloadBudget: 90_000_000, Caps: []uploadshape.Cap{entry, zone, sibling}}}
	e := daemon.New(time.Minute)
	e.Mode = "isolated-lab"
	e.Activity = func() identity.ActivitySnapshot { return a }
	e.UploadShaping = lab
	path := testSocket(t, e)
	call := func(q daemon.Request) result {
		t.Helper()
		v, err := daemon.Call(path, q)
		if err != nil {
			t.Fatalf("%s %v", q.Operation, err)
		}
		return result{query: q, reply: v, started: time.Now()}
	}
	var m model
	m.update(call(daemon.Request{Operation: "list", Version: 1}).reply, now)
	if uid != 0 {
		runEditKeys(t, &m, now, "right", "right", "enter", "1", ".", "2", "5", "enter")
		if m.editor != nil || m.canShape || lab.calls != 0 {
			t.Fatal("unprivileged editing must be unavailable")
		}
		return
	}
	m.limits.accept(call(daemon.Request{Operation: "upload-status", Generation: m.generation, Version: 1}), time.Now())
	q := runEditKeys(t, &m, now, "right", "right", "enter", "1", ".", "2", "5", "enter")
	if m.editor == nil || m.editor.stage != writing || runEditKeys(t, &m, now, "enter") != nil {
		t.Fatal(m.note, m.editor)
	}
	if q == nil || q.request.Operation != "upload-configure" {
		t.Fatal("missing configure")
	}
	m.acceptEdit(call(q.request), time.Now())
	if !strings.HasPrefix(m.note, "Saved ") {
		t.Fatal(m.note)
	}
	s := lab.Snapshot()
	entry.BitsPerSecond = 1_250_000
	if len(s.Caps) != 3 || !slices.Contains(s.Caps, entry) || !slices.Contains(s.Caps, zone) || !slices.Contains(s.Caps, sibling) || s.UploadBudget != 80_000_000 || s.DownloadBudget != 90_000_000 || lab.calls != 1 {
		t.Fatalf("lost settings: %+v", s)
	}
	q = runEditKeys(t, &m, now, "left", "enter", "left", "enter")
	if q == nil || q.request.Operation != "upload-configure" || *q.request.ExpectedVersion != s.Version {
		t.Fatal("priority did not apply on Enter", m.note)
	}
	m.acceptEdit(call(q.request), time.Now())
	s = lab.Snapshot()
	entry.TrafficPriority = ""
	if !strings.HasPrefix(m.note, "Saved Priority") || len(s.Caps) != 3 || !slices.Contains(s.Caps, entry) ||
		!slices.Contains(s.Caps, zone) || !slices.Contains(s.Caps, sibling) || lab.calls != 2 {
		t.Fatalf("unexpected priority result %q: %+v", m.note, s)
	}
	if runEditKeys(t, &m, now, "enter", "enter") != nil || m.editor != nil || lab.calls != 2 {
		t.Fatal("same priority should close without another configure")
	}
}

func TestRatePrecisionAndLimits(t *testing.T) {
	for s, n := range map[string]uint64{"0": 0, "1": 1_000_000, "1.000001": 1_000_001, "2.5": 2_500_000, "1000.000000": 1_000_000_000} {
		if got, err := parseRate(s); got != n || err != nil {
			t.Errorf("%s %d %v", s, got, err)
		}
	}
	for _, v := range []string{"", "-1", "1.0000001", "2.", "2.3.4", "0.1", "1e3", "1000.000001", "999999999999999999999", "."} {
		if _, err := parseRate(v); err == nil {
			t.Errorf("accepted %q", v)
		}
	}
}

func TestColumnEditorsAndScope(t *testing.T) {
	now := time.Now()
	var m model
	m.resetDemo(now)
	do := func(keys ...string) {
		t.Helper()
		for _, k := range keys {
			if s := runEditKeys(t, &m, now, k); s != nil {
				if s.request.Operation == "decide" {
					t.Fatal("column edit answered request")
				}
				m.demoEdit(s.request, now)
			}
		}
	}
	do("right", "enter", "left", "enter")
	do("right", "enter", "0", "enter")
	do("right", "enter", "tab", "2", ".", "7", "5", "enter")
	a := m.limits.byApp[limitKey{1000, "demo-Browser"}]
	if a.all.TrafficPriority != "" || a.all.BitsPerSecond != 0 || a.all.DownloadBitsPerSecond != 75_000_000 || a.internet.DownloadBitsPerSecond != 2_750_000 {
		t.Fatal(a, m.note)
	}
	do("right", "enter", "right", "enter", "right", "enter", "left", "enter")
	in, _ := m.apps[0].saved.label(true, true)
	out, _ := m.apps[0].saved.label(false, true)
	if in != "Allow" || out != "Block" || len(m.pending) != 2 {
		t.Fatal(in, out, m.note)
	}
	do("down", "enter", "right", "enter")
	out, _ = m.apps[1].saved.label(false, true)
	if m.editor != nil || out != "Allow+1" || len(m.inventory) != 8 || len(m.pending) != 2 {
		t.Fatal(out, m.note)
	}
}

func TestEditInvalidationAndUnknownReplies(t *testing.T) {
	now := time.Now()
	for _, change := range []string{"expiry", "generation", "connection", "version", "revision", "principal", "access", "prefix"} {
		t.Run(change, func(t *testing.T) {
			var m model
			m.resetDemo(now)
			if change == "expiry" {
				m.inventory[0].Expires = now.Add(time.Second)
			}
			m.editApp(m.apps[0], incomingField, now)
			q := runEditKeys(t, &m, now, "right", "enter")
			response := result{query: q.request, reply: m.demoEditReply(q.request, now)}
			at := now
			switch change {
			case "expiry":
				at = m.inventory[0].Expires
			case "generation":
				m.generation = "different"
			case "connection":
				m.disconnect("lost")
			case "version":
				m.inventory[0].Version++
			case "revision":
				m.sourceApps[0].app.Revision = "new"
			case "principal":
				m.sourceApps[0].uid++
			case "access":
				m.canRules = false
			case "prefix":
				m.sourceApps[0].app.Prefix = "/changed"
			}
			if m.acceptEdit(response, at) != nil || m.editor != nil {
				t.Fatal("stale edit survived", m.editor)
			}
		})
	}
	for _, reason := range []string{"lost", "mismatch", "refused", "stopping", "wrong generation", "publication", "wrong receipt", "read-only"} {
		t.Run(reason, func(t *testing.T) {
			var m model
			m.resetDemo(now)
			m.editApp(m.apps[0], outgoingField, now)
			q := runEditKeys(t, &m, now, "left", "enter")
			s := m.acceptEdit(result{query: q.request, reply: m.demoEditReply(q.request, now)}, now)
			if s == nil {
				t.Fatal("missing save")
			}
			saved := m.editor.preview
			res := result{query: s.request, reply: daemon.Response{Version: 1, Generation: m.generation, SavedRule: &saved}}
			switch reason {
			case "lost":
				res.err = errors.New("lost ack")
			case "mismatch":
				saved.Filter.UID++
			case "refused":
				res.reply.SavedRule = nil
				res.reply.Error = "conflict"
			case "stopping":
				res.reply.Stopping = true
			case "wrong generation":
				res.reply.Generation = "other"
			case "publication":
				res.reply.Error = "failed"
				res.reply.ErrorCode = "snapshot_unavailable"
			case "wrong receipt":
				res.query.MutationID = "bad"
			case "read-only":
				res.reply.ReadOnly = true
			}
			m.acceptEdit(res, now)
			if reason == "refused" {
				if !strings.Contains(m.note, "Save refused") {
					t.Fatal(m.note)
				}
			} else if m.note != unknownEdit {
				t.Fatal(reason, m.note)
			}
			if m.editor != nil || m.acceptEdit(res, now) != nil {
				t.Fatal("unexpected retry")
			}
		})
	}
}

func TestPreviewRejectsRetargetAndTruncation(t *testing.T) {
	now := time.Now()
	var m model
	m.resetDemo(now)
	m.editApp(m.apps[1], outgoingField, now)
	runEditKeys(t, &m, now, "right")
	p := m.editor
	p.name = strings.Repeat("long name ", 100)
	var preview *submission
	for i := 0; i < 50; i++ {
		_, can := m.render(minWidth, minHeight, now)
		preview = m.key("enter", now, can)
		if preview != nil {
			if i == 0 || p.offset != p.last {
				t.Fatal("submitted before displaying the scope")
			}
			break
		}
		m.key("pgdn", now, false)
	}
	if preview == nil || preview.request.Operation != "observed-rule-preview" || preview.request.ObservedTarget == nil || !preview.request.ObservedDraft.ApplicationPolicy {
		t.Fatal("missing observed preview", p.status)
	}
	req := preview.request
	reply := m.demoEditReply(req, now)
	expected := *reply.ObservedPreview
	for _, change := range []string{"replace", "token", "prefix", "app", "uid", "port", "expiry", "action", "process"} {
		v := expected
		switch change {
		case "replace":
			v.Replaces = &daemon.RuleVersionRef{ID: "other"}
		case "token":
			v.Token = ""
		case "prefix":
			v.Application.Prefix = "other"
		case "app":
			v.Application.Key = "other"
		case "uid":
			v.PrincipalUID++
		case "port":
			v.Rule.Filter.RemotePort = 80
		case "expiry":
			v.ExpiresAt = now
		case "action":
			v.Rule.Action = "ask"
		case "process":
			v.ProcessID = "different"
		}
		if p.acceptPreview(daemon.Response{ObservedPreview: &v}, now) {
			t.Fatal(change)
		}
	}
	checked := result{query: req, reply: reply}
	save := m.acceptEdit(checked, now)
	if save == nil || save.request.Operation != "observed-rule-save" || save.request.ObservedTarget != nil ||
		save.request.PreviewToken != expected.Token || save.request.ObservedDraft != req.ObservedDraft || m.acceptEdit(checked, now) != nil {
		t.Fatal("expected one save using the verified token and draft")
	}
}

func TestEnterIsTheOnlySaveKey(t *testing.T) {
	now := time.Now()
	for _, col := range []field{uploadField, downloadField, incomingField, outgoingField} {
		t.Run(fieldNames[col], func(t *testing.T) {
			var m model
			m.resetDemo(now)
			m.editApp(m.apps[0], col, now)
			if m.editor.numeric() {
				runEditKeys(t, &m, now, strings.Split(m.editor.current()+".0", "")...)
			}
			if q := runEditKeys(t, &m, now, "enter"); q != nil || m.editor != nil || !strings.Contains(m.note, "unchanged") {
				t.Fatal("unchanged value should close without a write", m.note)
			}
			m.editApp(m.apps[0], col, now)
			change := "right"
			if m.editor.numeric() {
				change = "2"
			}
			runEditKeys(t, &m, now, change)
			if m.key("enter", now, false) != nil || runEditKeys(t, &m, now, "y") != nil || m.editor.stage != drafting {
				t.Fatal("accepted undrawn Enter or obsolete save key")
			}
			s, can := m.render(minWidth, minHeight, now)
			if !can || !strings.Contains(plain(s), "Enter save") {
				t.Fatal(plain(s))
			}
			q := m.key("enter", now, can)
			if q == nil {
				t.Fatal("no request for displayed value")
			}
			m.demoEdit(q.request, now)
			if m.editor != nil || !strings.Contains(m.note, "Saved "+fieldNames[col]) {
				t.Fatal(m.note)
			}
		})
	}
}

func TestRulePreviewOnlyContinuesTheActiveEdit(t *testing.T) {
	now := time.Now()
	for _, change := range []string{"cancel", "refused", "lost", "wrong generation", "changed scope", "expired token", "replayed"} {
		t.Run(change, func(t *testing.T) {
			var m model
			m.resetDemo(now)
			open := func() result {
				m.editApp(m.apps[1], outgoingField, now)
				q := runEditKeys(t, &m, now, "right", "enter").request
				return result{query: q, reply: m.demoEditReply(q, now)}
			}
			first := open()
			switch change {
			case "cancel":
				runEditKeys(t, &m, now, "esc")
			case "refused":
				first.reply.Error = "denied"
			case "lost":
				first.err = errors.New("connection lost")
			case "wrong generation":
				first.reply.Generation = "other"
			case "changed scope":
				first.reply.ObservedPreview.Rule.Filter.Direction = "incoming"
			case "expired token":
				first.reply.ObservedPreview.ExpiresAt = now
			case "replayed":
				first.reply.Replayed = true
			}
			if m.acceptEdit(first, now) != nil {
				t.Fatal("invalid preview started a write")
			}
			if change != "cancel" && (m.editor == nil || m.editor.stage != drafting || m.editor.status == "") {
				t.Fatal("expected an error in the original editor")
			}
			runEditKeys(t, &m, now, "esc")
			next := open()
			if m.acceptEdit(first, now) != nil || m.editor.stage != previewing {
				t.Fatal("old result affected the new edit")
			}
			if m.acceptEdit(next, now) == nil || m.acceptEdit(next, now) != nil {
				t.Fatal("expected exactly one write for the new edit")
			}
		})
	}
}

func TestEditorErrorInsideFrame(t *testing.T) {
	now := time.Now()
	var m model
	m.resetDemo(now)
	runEditKeys(t, &m, now, "right", "right", "enter", "1", ".", "enter")
	for _, size := range [][2]int{{minWidth, minHeight}, {132, 34}} {
		s, _ := m.render(size[0], size[1], now)
		lines := strings.Split(plain(s), "\n")
		i := slices.IndexFunc(lines, func(line string) bool { return strings.Contains(line, "Use 1–1000 Mbit/s") })
		if i < 1 || i+1 >= len(lines) || !strings.HasPrefix(strings.TrimSpace(lines[i]), "│") ||
			!strings.HasSuffix(strings.TrimSpace(lines[i]), "│") || !strings.Contains(lines[i+1], "╰") ||
			!strings.Contains(lines[s.h-1], "Enter save") || !strings.Contains(plain(s), "Upload limit · All networks") {
			t.Fatal(plain(s))
		}
	}
	runEditKeys(t, &m, now, "5")
	if m.editor.status != "" {
		t.Fatal("correcting the input should clear the old error")
	}
}

func TestPriorityEnterAppliesAndCloses(t *testing.T) {
	now := time.Now()
	var m model
	m.resetDemo(now)
	version := m.limits.version
	runEditKeys(t, &m, now, "right", "enter")
	if q := runEditKeys(t, &m, now, "enter"); q != nil || m.editor != nil || m.limits.version != version {
		t.Fatal("choosing the existing priority should close without a write")
	}
	runEditKeys(t, &m, now, "enter", "left")
	if m.key("enter", now, false) != nil || m.editor == nil {
		t.Fatal("a choice must be visible before Enter applies it")
	}
	s, can := m.render(minWidth, minHeight, now)
	if !can || !strings.Contains(plain(s), "Enter apply") || strings.Contains(plain(s), "Only y") {
		t.Fatal(plain(s))
	}
	q := m.key("enter", now, can)
	if q == nil || q.request.Operation != "upload-configure" || *q.request.ExpectedVersion != version {
		t.Fatal("Enter did not submit the versioned priority change")
	}
	s, can = m.render(120, 24, now)
	if can || !strings.Contains(plain(s), "Applications") || !strings.Contains(plain(s), "Saving priority") {
		t.Fatal(plain(s))
	}
	if runEditKeys(t, &m, now, "enter", "y") != nil {
		t.Fatal("repeated input sent a second write")
	}
	m.demoEdit(q.request, now)
	if m.editor != nil || m.limits.version != version+1 || !strings.Contains(m.note, "Saved Priority") {
		t.Fatal(m.note)
	}
	runEditKeys(t, &m, now, "enter")
	if m.editor.current() != "normal" || runEditKeys(t, &m, now, "enter") != nil || m.editor != nil {
		t.Fatal("did not close on the newly saved priority")
	}
}

func TestShapingPreservesStoredAndBlocksStaleVersions(t *testing.T) {
	now := time.Now()
	var m model
	m.resetDemo(now)
	m.selected = m.apps[3].id
	runEditKeys(t, &m, now, "right", "enter", "left")
	m.limits.version++
	if m.key("enter", now, true) != nil || m.editor != nil {
		t.Fatal("changed config accepted")
	}
	m.editApp(m.apps[3], priorityField, now)
	save := runEditKeys(t, &m, now, "left", "enter")
	if save == nil {
		t.Fatal("missing priority update")
	}
	q := save.request.UploadConfig
	if q.StoredEdit == nil || !q.StoredEdit.StoredOnly || q.StoredEdit.Application != "demo-Atlas" || q.StoredEdit.TrafficPriority != "" || len(q.Caps) != 3 {
		t.Fatalf("invalid stored edit: %+v", q)
	}
	m.acceptEdit(result{query: save.request, err: errors.New("lost ack")}, now)
	if m.note != unknownEdit || m.editor != nil {
		t.Fatal("missing priority result", m.note)
	}
	m.editApp(m.apps[0], downloadField, now)
	req := runEditKeys(t, &m, now, "1", ".", "1", "enter").request
	s := uploadshape.Snapshot{Version: m.limits.version + 1, Enabled: true, Status: "Applying", UploadBudget: q.UploadBudget, DownloadBudget: q.DownloadBudget, Caps: m.editor.desiredCaps()}
	s.Caps[0].UID++
	m.acceptEdit(result{query: req, reply: daemon.Response{Version: 1, Generation: m.generation, UploadShaping: &s}}, now)
	if m.note != unknownEdit {
		t.Fatal("wrong returned settings", m.note)
	}
}
