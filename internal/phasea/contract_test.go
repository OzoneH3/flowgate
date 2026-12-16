package phasea

import (
	"testing"
	"unsafe"
)

func TestPhaseALayout(t *testing.T) {
	for _, tc := range []struct{ actual, want uintptr }{
		{unsafe.Sizeof(flow{}), 16}, {unsafe.Sizeof(lease{}), 56}, {unsafe.Sizeof(binding{}), 32}, {unsafe.Sizeof(ticket{}), 104}, {unsafe.Sizeof(kernelEvent{}), 80}, {unsafe.Sizeof(arrival{}), 56}, {unsafe.Sizeof(sequence{}), 80}, {unsafe.Sizeof(receiptKey{}), 16}, {unsafe.Sizeof(sent{}), 40},
		{unsafe.Sizeof(health{}), 24}, {unsafe.Sizeof(pin{}), 24}, {unsafe.Sizeof(conversation{}), 40}, {unsafe.Sizeof(reverse{}), 24},
	} {
		if tc.actual != tc.want {
			t.Fatal(tc)
		}
	}
	if (*Item)(nil).Candidate() || (&Item{}).Candidate() {
		t.Fatal("no epoch")
	}
}
