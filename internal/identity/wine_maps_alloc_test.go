package identity

import (
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestWineMappingFieldsExact(t *testing.T) {
	for _, line := range []string{
		"", "\t \v", "\xff \xfe",
		"1-2\tr-xp 0 00:01 123 /a/B.ExE.so",
		"1-2 r-xp 0 00:01 123 /memfd:wine-mapping (deleted)",
		"1-2 r-xp 0 00:01 123 /a\u2002B\u00a0C\tD E F G.exe",
		"1-2 r-xp 0 00:01 123 /a" + strings.Repeat(" B", 1024) + ".exe",
	} {
		var scratch [8]string
		if got, want := mappingFields(line, scratch[:0]), strings.Fields(line); !slices.Equal(got, want) {
			t.Fatalf("mapping fields changed for %q", line)
		}
	}
}

func TestWineMappingPrefixAndHint(t *testing.T) {
	path := t.TempDir() + "/maps"
	if wineMappingPrefix(path) != "" {
		t.Fatal("missing maps returned evidence")
	}
	if _, _, err := classifyProcessMaps(path, "/native"); err == nil {
		t.Fatal("missing maps treated as a definitive hint")
	}
	var saved string
	for _, data := range []string{
		"/first/ntdll.dll\n", "", "native\n",
		strings.Repeat("q", processMapsLimit-10) + "/ntdll.dll",
		strings.Repeat("x", processMapsLimit) + "/ntdll.so",
		"/ntdll.so\n" + strings.Repeat("x", processMapsLimit),
		"native again\n",
	} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		got := wineMappingPrefix(path)
		if got != string(readBound(path, processMapsLimit)) {
			t.Fatalf("mapping prefix changed for %d bytes", len(data))
		}
		if saved == "" {
			saved = got
		}
		text, hint, err := classifyProcessMaps(path, "/native")
		full, want, errFull := inspectProcessMaps(path, "/native")
		if text != "" || hint != want || (err != nil) != (errFull != nil) || (err != nil) != (len(data) > processMapsLimit) || (want && data != full) {
			t.Fatalf("unexpected hint or error for %d bytes: hint=%v full=%v errors=%v,%v", len(data), hint, want, err, errFull)
		}
	}
	if saved != "/first/ntdll.dll\n" {
		t.Fatal("later reads mutated returned mapping")
	}
	if _, hint, err := scanMaps(&mapsFailureReader{}, "/native", false); hint || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal("partial read became a hint", hint, err)
	}
}

func TestWineMappingThreadGroupInput(t *testing.T) {
	base := t.TempDir()
	for _, tc := range []struct {
		data string
		want int
	}{
		{"Name:\t\xff\nTgid:\u200245\nTgid: 46", 45},
		{"Tgid: bad\nTgid: 46", 0},
		{strings.Repeat(" ", 8192) + "\nTgid: 87", 0},
		{"Tgid: 42", 42},
	} {
		if err := os.WriteFile(base+"/status", []byte(tc.data), 0600); err != nil {
			t.Fatal(err)
		}
		if got := threadGroup(base); got != tc.want {
			t.Fatalf("got %d, want %d", got, tc.want)
		}
	}
}
