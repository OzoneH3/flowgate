package identity

import "testing"

func TestWineSettingsIdentity(t *testing.T) {
	keys := map[string]bool{}
	for _, prefix := range []string{"/test/one", "/test/two"} {
		for _, exe := range []string{"/test/alpha.exe", "/test/beta.exe"} {
			a := Application{Kind: "wine", Executable: exe, Revision: "verified", Prefix: prefix}
			a.Key = ApplicationKey(1000, a)
			s := Socket{UID: 1000, Cookie: "42"}
			r := RuntimeApplication{Application: a, UID: 1000, Evidence: TableEvidence{Generation: "current", UID: 1000, Prefix: prefix, BrokerPID: 9, BrokerStart: "10", SocketCookie: s.Cookie, Owners: []WindowsOwner{{Created: 3, PID: 1, Image: exe}}}}
			if !r.verifiedWineSetting(s) || keys[a.Key] {
				t.Fatal("identity not distinct", a)
			}
			keys[a.Key] = true
			for _, mutate := range []func(*RuntimeApplication){
				func(v *RuntimeApplication) { v.UID++ }, func(v *RuntimeApplication) { v.Application.Prefix += "/different" },
				func(v *RuntimeApplication) { v.Application.Executable += "2" }, func(v *RuntimeApplication) { v.Application.Revision = "" },
				func(v *RuntimeApplication) { v.DisplaySource = "last-verified-snapshot" }, func(v *RuntimeApplication) { v.Evidence.Owners = append(v.Evidence.Owners, WindowsOwner{}) },
				func(v *RuntimeApplication) { v.Evidence.SocketCookie = "replacement" }, func(v *RuntimeApplication) { v.Evidence.Generation = "" },
				func(v *RuntimeApplication) { v.Application.Kind = "wine-unresolved" },
			} {
				bad := r
				mutate(&bad)
				if bad.verifiedWineSetting(s) {
					t.Fatal("accepted changed evidence")
				}
			}
		}
	}
}
