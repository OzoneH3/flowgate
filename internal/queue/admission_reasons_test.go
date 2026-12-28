package queue

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"flowgate/internal/queuehealth"
)

func TestAdmissionReasonBoundaries(t *testing.T) {
	type reasons = queuehealth.AdmissionReasons
	for _, tc := range []struct {
		name                                string
		proof                               bool
		waiting, size, active, count, bytes int
		mask                                uint8
		want                                reasons
	}{
		{"waiting", false, 16, 128, 0, 16, 2048, 1, reasons{Waiting: 1}},
		{"borrow", false, 15, 128, 1, 16, 2048, 0, reasons{}},
		{"reserve", false, 15, 128, 1, 32, MaxAttributionBytes - SharedAttributionByteReserve, 17, reasons{Headroom: 1}},
		{"overlap", false, 16, 128, 0, 48, MaxAttributionBytes, 3, reasons{Waiting: 1, GlobalPackets: 1, GlobalBytes: 1}},
		{"initial", true, 16, 128, 16, 32, 4096, 1, reasons{InitialPackets: 1}},
		{"exactBytes", true, 15, 16384, 0, 15, 245760, 0, reasons{}},
		{"bytes", true, 16, 16384, 0, 16, 262144, 1, reasons{InitialBytes: 1}},
		{"both", true, 32, 8192, 0, 32, 262144, 1, reasons{InitialPackets: 1, InitialBytes: 1}},
		{"globalCount", false, 0, 128, 0, 48, 6144, 2, reasons{GlobalPackets: 1}},
		{"globalBytes", false, 0, 128, 0, 32, MaxAttributionBytes, 2, reasons{GlobalBytes: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := holdWorkers()
			w.firstHolding = tc.proof
			p := firstJob(1, 8001)
			p.size = tc.size
			key := p.key()
			w.count, w.bytes = tc.count, tc.bytes
			w.active[key], w.activeBatch[key] = tc.active > 0, tc.active
			for range tc.waiting + tc.active {
				w.jobs[key] = append(w.jobs[key], p)
			}
			mask, cause := w.limitsLocked(p, key)
			if mask != tc.mask {
				t.Fatalf("mask %d want %d", mask, tc.mask)
			}
			if mask != 0 {
				w.recordRefusalLocked(mask, cause)
			}
			g := w.healthGauges()
			if g.AdmissionReasons != tc.want || w.endpointRefusals != uint64(mask&1) || w.globalRefusals != uint64((mask>>1)&1) {
				t.Fatalf("detail %+v", g)
			}
		})
	}
}

func TestAdmissionReasonsPublishedOnce(t *testing.T) {
	w := holdWorkers()
	w.firstHolding = false
	p := firstJob(1, 8001)
	for range MaxAttributionPerEndpoint {
		if !w.submit(p) {
			t.Fatal("setup")
		}
	}
	if w.submitWait(context.Background(), p) {
		t.Fatal("admitted excess")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	w.submitWait(ctx, p)
	g := w.healthGauges()
	var r queuehealth.Registry
	session := r.Start(101, "both")
	session.GaugeSource(w.healthGauges)
	defer session.End()
	public, _ := json.Marshal(r.Snapshot(false))
	if strings.Contains(string(public), "shared_admission_limits") {
		t.Fatal("visible outside admin")
	}
	admin := r.Snapshot(true)
	if admin.Sessions[0].SharedAdmissionLimits == nil {
		t.Fatal("missing breakdown")
	}
	legacy, _ := json.Marshal(admin.Sessions[0].Gauges)
	if strings.Contains(string(legacy), "waiting_limit_refusals") {
		t.Fatal("incompatible new gauge")
	}
	b, err := json.Marshal(admin)
	if err != nil || !strings.Contains(string(b), `"waiting_limit_refusals":"1"`) || strings.Contains(string(b), "global_packet_refusals") || g.EndpointRefusals != "1" {
		t.Fatal(string(b), err)
	}
	w.stop()
}

func TestImmediateAdmissionShareAndCensus(t *testing.T) {
	w := holdWorkers()
	w.firstHolding = false
	p := firstJob(1, 8001)
	p.binding = &queueBinding{tcp: true}
	p.flow.Protocol = "tcp"
	for i := range openingWatermark {
		j := firstJob(uint32(i+2), 8100+i)
		j.flow.Protocol = "tcp"
		j.binding = p.binding
		if !w.submit(j) {
			t.Fatal(i)
		}
	}
	if w.submitNow(context.Background(), p) || w.reasons.OpeningShare != 1 || w.globalRefusals != 0 {
		t.Fatal(w.reasons)
	}
	w.stop()

	w = holdWorkers()
	w.firstHolding = false
	p = firstJob(1, 8001)
	for i := range MaxCensusPackets {
		j := firstJob(uint32(i+2), 8100+i)
		w.census[j.key()] = true
		if !w.submit(j) {
			t.Fatal(i)
		}
	}
	w.census[p.key()] = true
	if w.submitNow(context.Background(), p) || w.reasons.Census != 1 {
		t.Fatal(w.reasons)
	}
	w.stop()
}
