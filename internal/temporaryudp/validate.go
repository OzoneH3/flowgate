package temporaryudp

import (
	"bytes"
	"encoding/json"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Decoding into a Go struct alone accepts case aliases, null and duplicate
// keys. Do not let two implementations disagree about what was reviewed.
func object(data []byte, keys string) (map[string]json.RawMessage, bool) {
	d := json.NewDecoder(bytes.NewReader(data))
	tok, err := d.Token()
	if err != nil || tok != json.Delim('{') {
		return nil, false
	}
	out := make(map[string]json.RawMessage)
	for d.More() {
		key, err := d.Token()
		s, ok := key.(string)
		if !ok || err != nil || s == "" || strings.ContainsAny(s, " \t\r\n") || !strings.Contains(" "+keys+" ", " "+s+" ") || out[s] != nil {
			return nil, false
		}
		var v json.RawMessage
		if d.Decode(&v) != nil || bytes.Equal(v, []byte("null")) {
			return nil, false
		}
		out[s] = v
	}
	if t, e := d.Token(); e != nil || t != json.Delim('}') {
		return nil, false
	}
	_, err = d.Token()
	return out, err == io.EOF
}

const scopeKeys = " session revision at_ns interface attachment zone policy port"

func Decimal(v string, allowZero bool) (uint64, bool) {
	n, err := strconv.ParseUint(v, 10, 64)
	return n, err == nil && (allowZero || n != 0) && strconv.FormatUint(n, 10) == v
}

// Validate checks the original IPC bytes in addition to the typed request.
// generation, preview_token and temporary_udp are outer envelope members.
func Validate(data []byte, op string, q *Request, token string) string {
	if q == nil || !utf8.Valid(data) {
		return "invalid_request"
	}
	if q.Version != Version {
		return "unsupported_version"
	}
	outer := "version operation generation temporary_udp"
	fields := "version"
	switch op {
	case "status", "permissions":
	case "wait", "outcomes":
		fields += " after"
		if _, ok := Decimal(q.After, true); !ok {
			return "invalid_cursor"
		}
	case "review", "decline":
		fields += " review_id"
		if _, ok := Decimal(q.ReviewID, false); !ok {
			return "invalid_review"
		}
	case "auto-review":
		fields += " session revision at_ns interface attachment zone policy mode"
		if q.Mode != "retained" && q.Mode != "retry-only" {
			return "invalid_watch"
		}
	case "stop-auto-review":
		fields += " auto_id"
		if _, ok := Decimal(q.AutoID, false); !ok {
			return "invalid_auto_id"
		}
	case "watch":
		fields += scopeKeys + " mode first_observed_port"
		if (q.Port != 0) == q.FirstObservedPort || (q.Mode != "retained" && q.Mode != "retry-only") {
			return "invalid_watch"
		}
	case "preview":
		fields += scopeKeys + " kind review_id target peer duration_ms reply interactive"
		if q.Kind == "answer" {
			if _, ok := Decimal(q.ReviewID, false); !ok {
				return "invalid_review"
			}
		} else if q.Kind != "advance" || q.ReviewID != "" {
			return "invalid_review"
		}
		if q.Port == 0 || q.Reply != "same-socket" {
			return "invalid_scope"
		}
		if q.DurationMS != 0 && (q.DurationMS < MinDurationMS || q.DurationMS > MaxDurationMS) {
			return "invalid_duration"
		}
		if q.Target == "one-port" {
			if q.Peer != "" {
				return "invalid_scope"
			}
		} else if (q.Target != "" && q.Target != "exact") || q.Peer == "" {
			return "invalid_scope"
		}
	case "confirm", "receipt":
		outer += " preview_token"
		if len(token) < 24 || len(token) > 96 {
			return "invalid_token"
		}
		if op == "confirm" {
			fields += " machine_acknowledged hidden_risk_acknowledged changing_acknowledged future_acknowledged duration_chosen"
		}
	case "end":
		fields += " permission_id epoch"
		if _, ok := Decimal(q.Epoch, false); !ok || len(q.PermissionID) != 2 || q.PermissionID[0] != 's' || q.PermissionID[1] < '0' || q.PermissionID[1] > '7' {
			return "invalid_permission"
		}
	default:
		return "unsupported_operation"
	}
	top, ok := object(data, outer)
	if !ok {
		return "invalid_request"
	}
	v, ok := object(top["temporary_udp"], fields)
	if !ok {
		return "invalid_request"
	}
	if op == "preview" || op == "watch" || op == "auto-review" {
		for _, s := range []string{q.Session, q.Revision, q.Attachment, q.AtNS} {
			if _, ok := Decimal(s, false); !ok {
				return "invalid_snapshot"
			}
		}
		if q.Interface == "" || len(q.Interface) > 15 || (q.Zone != "internet" && q.Zone != "local") || (q.Policy != "positive-clearance" && q.Policy != "informed") {
			return "invalid_scope"
		}
		if q.Port == 0 && v["port"] != nil {
			return "invalid_scope"
		}
		if (q.Target == "one-port" && v["peer"] != nil) || (q.Kind == "advance" && v["review_id"] != nil) {
			return "invalid_scope"
		}
		if v["duration_ms"] != nil && q.DurationMS == 0 {
			return "invalid_duration"
		}
	}
	return ""
}
