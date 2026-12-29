package daemon

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestScopedTemporaryDocument(t *testing.T) {
	raw := `{"version":1,"operation":"scoped-temporary-preview","generation":"G","id":"0123456789abcdef0123456789abcdef","action":"block","duration_seconds":15,"temporary_match":{"identity":"process","protocol":"current","address":"current","port":"current","network":"current"}}`
	valid := func(s string) bool {
		var q Request
		return json.Unmarshal([]byte(s), &q) == nil && validTemporaryDocument([]byte(s), q)
	}
	for _, d := range []int{15, 30, 60, 300, 600, 1800, 3600} {
		if !valid(strings.Replace(raw, ":15,", fmt.Sprintf(":%d,", d), 1)) {
			t.Fatal(d)
		}
	}
	for _, pair := range [][2]string{
		{`"identity":"process",`, ""}, {`"identity":"process"`, `"Identity":"application"`},
		{`"address":"current"`, `"address":"current","address":"any"`},
		{`"port":"current"`, `"port":"current","other":"any"`},
		{`"network":"current"`, `"network":"any"`}, {`"protocol":"current"`, `"protocol":"*"`},
		{`"duration_seconds":15`, `"duration_seconds":0`}, {`"duration_seconds":15`, `"duration_seconds":16`},
		{`"action":"block"`, `"action":"block","action":"allow"`}, {"-preview", "-confirm"},
		{`"version":1`, `"version":1,"session_match":{}`}, {`"action":"block"`, `"action":null`},
	} {
		if valid(strings.Replace(raw, pair[0], pair[1], 1)) {
			t.Fatal(pair)
		}
	}
}
func TestScopedTemporarySuspendBoundary(t *testing.T) {
	if bootTimeNS() <= 0 {
		t.Fatal("suspend-aware clock unavailable")
	}
	stamp := int64(time.Second)
	limit := temporaryLimit{clock: func() int64 { return stamp }, end: stamp + int64(15*time.Second)}
	if limit.remaining() != 15*time.Second {
		t.Fatal("wrong duration")
	}
	stamp += int64(15*time.Second) - 1
	if limit.remaining() != 1 {
		t.Fatal("early expiry")
	}
	stamp++
	if limit.live() {
		t.Fatal("deadline inclusive")
	}
	stamp--
	if limit.live() {
		t.Fatal("retired permission revived")
	}
	stamp = 0
	second := temporaryLimit{clock: limit.clock, end: limit.end}
	if second.live() {
		t.Fatal("clock error accepted")
	}
	stamp++
	if second.live() {
		t.Fatal("recovered clock revived permission")
	}
}
