package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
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
