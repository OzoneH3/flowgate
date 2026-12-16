package hostfirewall

import (
	"encoding/json"
	"errors"
	ct "github.com/ti-mo/conntrack"
	"os"
	"path/filepath"
	"testing"
)

func TestUnenrolledCutoverChecksRetiredFlowBeforePublication(t *testing.T) {
	path := filepath.Join(t.TempDir(), "retired")
	calls := 0
	var rows []ct.Flow
	var failure error
	read := func() ([]ct.Flow, error) { calls++; return rows, failure }
	if err := checkRetiredLedger(path, read); err != nil || calls != 0 {
		t.Fatal("unused gate required a conntrack dump", err)
	}
	put := func(data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	put([]byte("{}"))
	if err := checkRetiredLedger(path, read); err != nil || calls != 0 {
		t.Fatal("empty ledger", err)
	}
	for _, data := range []string{"{", "null", "[]"} {
		put([]byte(data))
		if checkRetiredLedger(path, read) == nil || calls != 0 {
			t.Fatal("invalid ledger accepted", data)
		}
	}
	old := ct.Flow{ID: 900, Zone: 7}
	data, err := json.Marshal(map[string]bool{continuityKey(old): true})
	if err != nil {
		t.Fatal(err)
	}
	put(data)
	failure = errors.New("snapshot incomplete")
	if !errors.Is(checkRetiredLedger(path, read), failure) {
		t.Fatal("missing snapshot treated as empty")
	}
	failure = nil
	rows = []ct.Flow{old}
	if checkRetiredLedger(path, read) == nil {
		t.Fatal("live exception could enter ordinary preservation")
	}
	rows[0].ID++
	if err := checkRetiredLedger(path, read); err != nil {
		t.Fatal("different connection refused", err)
	}
	rows = nil
	if err := checkRetiredLedger(path, read); err != nil {
		t.Fatal("expired connection refused", err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != string(data) {
		t.Fatal("inspection mutated retirement evidence")
	}
}
