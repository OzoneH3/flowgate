package daemon

import (
	"bytes"
	"encoding/json"
	"errors"
	"flowgate/internal/identity"
	"flowgate/internal/policy"
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

type responseSink struct {
	net.Conn
	dst      io.Writer
	deadline time.Time
	writes   int
}

func (s *responseSink) SetWriteDeadline(d time.Time) error { s.deadline = d; return nil }
func (s *responseSink) Write(data []byte) (int, error) {
	s.writes++
	if s.dst == nil {
		return 0, io.ErrClosedPipe
	}
	return s.dst.Write(data)
}
func responseFixture(n int) Response {
	rule := policy.Rule{ID: "rule", Executable: "/opt/one", Filter: policy.Filter{Revision: "stored", UID: 1000}}
	rule.Filter.Application = identity.ApplicationKey(1000, identity.Application{Executable: rule.Executable, Kind: "native"})
	r := Response{Generation: "current", Rules: []policy.Rule{rule}, SavedRule: &rule, Events: make([]Event, n)}
	for i := range r.Events {
		r.Events[i] = Event{
			ID: fmt.Sprint(i), State: "awaiting-decision",
			Conflicts:     []string{"a", "b"},
			ScopePreviews: map[string]string{"app": "all", "endpoint": "one"},
			Attribution: identity.Attribution{
				Owners:      []identity.Process{{PID: i + 1, Executable: "some path"}},
				Application: &identity.Application{Executable: "/opt/one"},
				Sockets:     make([]identity.Socket, 2),
			},
		}
	}
	return r
}

func TestAPIResponseEncoding(t *testing.T) {
	r := responseFixture(3)
	for _, s := range []string{"", "é", "<>&\u2028\u2029\n\t", "\xff\xfe"} {
		r.Events[0].Reason = s
		r.Events[0].Attribution.Owners[0].Executable = s
		r.SavedRule.Executable = s
		for _, v := range []Response{{}, r, {Error: s, ReadOnly: true}, {SavedRule: r.SavedRule, Capabilities: []string{"experimental-wine-tcp-shaping-v1"}}} {
			var want, got bytes.Buffer
			if err := json.NewEncoder(&want).Encode(&v); err != nil {
				t.Fatal(err)
			}
			c := &responseSink{dst: &got}
			before := time.Now()
			if err := writeAPIResponse(c, &v); err != nil {
				t.Fatal(err)
			}
			if c.writes != 1 || c.deadline.Before(before.Add(apiIOTimeout)) || c.deadline.After(time.Now().Add(apiIOTimeout)) {
				t.Fatal("reply must have one bounded write")
			}
			if !bytes.Equal(got.Bytes(), want.Bytes()) {
				t.Fatalf("API reply changed for %q", s)
			}
		}
	}
	c := new(responseSink)
	if err := writeAPIResponse(c, &r); !errors.Is(err, io.ErrClosedPipe) || c.writes != 1 {
		t.Fatalf("write failure: %v after %d writes", err, c.writes)
	}
	r.ServerTime = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	c = &responseSink{dst: io.Discard}
	if err := writeAPIResponse(c, &r); err == nil || c.writes != 0 {
		t.Fatal("invalid response was written")
	}
}

func BenchmarkWriteAPIResponse(b *testing.B) {
	for _, n := range []int{1, 128} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			r := responseFixture(n)
			c := &responseSink{dst: io.Discard}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := writeAPIResponse(c, &r); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
