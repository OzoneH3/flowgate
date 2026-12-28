package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flowgate/internal/identity"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"
)

func listEncodingFixture(uid uint32, rows, events int) Response {
	r := responseFixture(events)
	r.PeerUID = uid
	r.Activity = &identity.ActivitySnapshot{
		Rows: make([]identity.ActivityRow, rows),
		Processes: map[string]identity.ActivityProcess{
			"z": {PID: 20, UID: uid, Executable: "another owner"},
			"a": {PID: 11, UID: uid, Executable: fmt.Sprintf("owner-%d<>&\u2028\u2029\n\xff", uid)},
		},
	}
	for i := range r.Activity.Rows {
		r.Activity.Rows[i] = identity.ActivityRow{
			ID: fmt.Sprint(i), Owners: []string{"a", "z"},
			Socket:   identity.Socket{UID: uid, Protocol: "tcp"},
			FastPath: &identity.FastPathPresentation{State: "unknown", Code: "status_unavailable"},
		}
	}
	return r
}

func TestListResponseEncoding(t *testing.T) {
	large := listEncodingFixture(1000, 1024, 256)
	small := listEncodingFixture(1001, 1, 8)
	// The estimate must never limit or truncate a reply.
	small.Activity.Rows[0].Evidence = strings.Repeat("<&>", 4096)
	for i, r := range []Response{large, small, {Activity: &identity.ActivitySnapshot{}}, listEncodingFixture(1002, 0, 0), listEncodingFixture(1003, 32, 7), listEncodingFixture(1004, 0, 8)} {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			t.Parallel()
			var want bytes.Buffer
			if err := json.NewEncoder(&want).Encode(r.wireProjection()); err != nil {
				t.Fatal(err)
			}
			for range 3 {
				var got bytes.Buffer
				c := &responseSink{dst: &got}
				before := time.Now()
				if err := writeAPIResponse(c, &r); err != nil {
					t.Fatal(err)
				}
				if c.writes != 1 || c.deadline.Before(before.Add(apiIOTimeout)) || c.deadline.After(time.Now().Add(apiIOTimeout)) {
					t.Fatal("expected a single bounded write")
				}
				if !bytes.Equal(got.Bytes(), want.Bytes()) {
					t.Fatalf("wire mismatch for peer %d: got %d bytes, want %d", r.PeerUID, got.Len(), want.Len())
				}
			}
		})
	}
}

type canceledListWriter struct{}

func (canceledListWriter) Write([]byte) (int, error) { return 0, context.Canceled }

func TestListResponseEncodingForPeer(t *testing.T) {
	uid := uint32(1000)
	e := New(time.Second)
	e.APIUID = &uid
	input := listEncodingFixture(uid, 128, 16)
	input.Activity.Processes["z"] = identity.ActivityProcess{UID: uid + 1, Executable: "/opt/hidden-uid-marker"}
	input.Activity.Rows[0].Owners = []string{"a"}
	for i := range input.Events {
		input.Events[i].Attribution.Owners[0].UID = uid + uint32(i%2)
	}
	for _, admin := range []bool{false, true} {
		s := e.activityForPeer(*input.Activity, uid, admin)
		r := Response{PeerUID: uid, Activity: &s}
		for _, v := range input.Events {
			if admin || v.Attribution.Owners[0].UID == uid {
				r.Events = append(r.Events, eventFor(v, uid, admin))
			}
		}
		var want, got bytes.Buffer
		if err := json.NewEncoder(&want).Encode(r.wireProjection()); err != nil {
			t.Fatal(err)
		}
		if err := writeAPIResponse(&responseSink{dst: &got}, &r); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got.Bytes(), want.Bytes()) || bytes.Contains(got.Bytes(), []byte("/opt/hidden-uid-marker")) != admin {
			t.Fatalf("changed wire or visibility for admin=%t", admin)
		}
		checkListEncodingFailure(t, r)
	}
}

func checkListEncodingFailure(t *testing.T, r Response) {
	t.Helper()
	c := &responseSink{dst: canceledListWriter{}}
	if err := writeAPIResponse(c, &r); !errors.Is(err, context.Canceled) || c.writes != 1 {
		t.Fatalf("canceled write: %v after %d writes", err, c.writes)
	}
	// ServerTime follows the activity rows, so this fails late in encoding.
	r.ServerTime = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	c = &responseSink{dst: io.Discard}
	if err := writeAPIResponse(c, &r); err == nil || c.writes != 0 {
		t.Fatalf("invalid response: %v after %d writes", err, c.writes)
	}
}

func BenchmarkWriteListResponse(b *testing.B) {
	for _, rows := range []int{32, 1024, 3072} {
		b.Run(fmt.Sprint(rows), func(b *testing.B) {
			r := listEncodingFixture(1000, rows, min(rows/4, 256))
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

func TestListResponseEncodingVisibleEventThreshold(t *testing.T) {
	uid := uint32(1000)
	e := New(time.Second)
	e.APIUID = &uid
	for _, admin := range []bool{false, true} {
		for _, visible := range []int{7, 8, 9} {
			t.Run(fmt.Sprintf("admin=%t/visible=%d", admin, visible), func(t *testing.T) {
				r := listEncodingFixture(uid, 1025, visible)
				r.Activity.Processes["z"] = identity.ActivityProcess{UID: uid + 1, Executable: "/opt/hidden-uid-marker"}
				for i := range r.Activity.Rows[:1024] {
					r.Activity.Rows[i].Owners = []string{"a"}
				}
				// The last row has mixed owners. Choose the writer from
				// the visible event count on each side of the threshold.
				s := e.activityForPeer(*r.Activity, uid, admin)
				r.Activity = &s
				for i, v := range r.Events {
					v.Attribution.Owners[0].UID = uid
					r.Events[i] = eventFor(v, uid, admin)
				}
				if len(s.Rows) < 1024 {
					t.Fatal("missing visible rows")
				}
				// Straddle a 64 KiB boundary with a single large string, then
				// exercise a marshal failure after the activity was encoded.
				const boundary = 64 << 10
				var want, got bytes.Buffer
				if err := json.NewEncoder(&want).Encode(r.wireProjection()); err != nil {
					t.Fatal(err)
				}
				padding := 2*boundary - want.Len()%boundary + (visible - 8)
				s.Rows[1023].Evidence = strings.Repeat("x", padding)
				want.Reset()
				if err := json.NewEncoder(&want).Encode(r.wireProjection()); err != nil {
					t.Fatal(err)
				}
				if (want.Len()-(visible-8))%boundary != 0 {
					t.Fatal("padding did not reach the expected boundary")
				}
				c := &responseSink{dst: &got}
				if err := writeAPIResponse(c, &r); err != nil {
					t.Fatal(err)
				}
				if c.writes != 1 || !bytes.Equal(got.Bytes(), want.Bytes()) || bytes.Contains(got.Bytes(), []byte("/opt/hidden-uid-marker")) != admin {
					t.Fatalf("changed list or visibility at %d bytes", want.Len())
				}
				checkListEncodingFailure(t, r)
			})
		}
	}
}
