package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"flowgate/internal/identity"
	"fmt"
	"io"
	"strings"
	"testing"
)

func TestProofWorkerBounds(t *testing.T) {
	for _, n := range []int{0, 129} {
		raw, _ := json.Marshal(make([]struct{}, n))
		var out bytes.Buffer
		if serveProof(strings.NewReader("prove "+hex.EncodeToString(raw)+"\n"), &out) == nil || out.Len() != 0 {
			t.Fatal(n, out.String())
		}
	}
}

func TestBatchInspectionIsScopedToOneProof(t *testing.T) {
	calls := 0
	read := func(pid int) (identity.Process, error) {
		calls++
		if pid == 2 {
			return identity.Process{}, io.ErrUnexpectedEOF
		}
		return identity.Process{PID: pid, Start: fmt.Sprint(calls)}, nil
	}
	one := batchInspector(read)
	a, _ := one(1)
	for range 64 {
		if b, err := one(1); err != nil || b.Start != a.Start {
			t.Fatal("lost batch snapshot")
		}
		if _, err := one(2); err != io.ErrUnexpectedEOF {
			t.Fatal("inspection failure lost")
		}
	}
	if calls != 2 {
		t.Fatal(calls)
	}
	b, err := batchInspector(read)(1)
	if err != nil || b.Start == a.Start || calls != 3 {
		t.Fatal("retained inspection across proofs")
	}
}
