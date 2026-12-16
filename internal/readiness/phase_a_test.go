package readiness

import "testing"

func TestIsolatedDesktopMarkOwnership(t *testing.T) {
	for _, r := range []string{
		`[{"fwmark":"0xca6c"}]`, `[{"fwmark":"0x80000","fwmask":"0xff0000"}]`,
		`[{"fwmark":"0x30000000","fwmask":"0x30000000"}]`,
	} {
		if err := routingSelectors([]byte(r), true); err != nil {
			t.Errorf("%s: %v", r, err)
		}
	}
	if compatibleRouting([]byte(`[{"fwmark":"0xca6c"}]`)) == nil {
		t.Fatal("stock selector behavior changed")
	}
	for _, r := range []string{`[{"fwmask":"0x1"}]`, `[{"fwmark":"bad"}]`, `[{"fwmark":2,"fwmask":1}]`} {
		if routingSelectors([]byte(r), true) == nil {
			t.Errorf("accepted %s", r)
		}
	}
	const pkt = `{"meta":{"key":"mark"}}`
	const ct = `{"ct":{"key":"mark"}}`
	const pri = `{"meta":{"key":"priority"}}`
	write := func(k, v string) string { return `{"mangle":{"key":` + k + `,"value":` + v + `}}` }
	for _, tc := range []struct {
		s    string
		pass bool
	}{
		{write(pkt, `{"|":[`+pkt+`,524288]}`), true},
		{write(ct, `{"|":[`+ct+`,32]}`), true},
		{write(ct, `{"&":[`+ct+`,4294967040]}`), true},
		{write(ct, `{"^":[`+ct+`,134217728]}`), false},
		{write(ct, `{"&":[`+ct+`,255]}`), false},
		{write(ct, pkt), false}, {write(pkt, ct), false}, {write(pri, "42"), false},
		{`{"match":{"left":` + pkt + `,"right":1073741824,"op":"=="}}`, true},
		{`{"match":{"left":` + ct + `,"right":1073741824,"op":"=="}}`, false},
	} {
		b := []byte(`{"nftables":[{"rule":{"family":"inet","table":"foreign","chain":"a","expr":[` + tc.s + `]}}]}`)
		err := guestRules(b, "boundary")
		if err == nil {
			err = nftMarks(b, true)
		}
		if (err == nil) != tc.pass {
			t.Errorf("%s: %v", tc.s, err)
		}
	}
}
