package identity

import (
	"syscall"
	"testing"
)

func TestReportedWineBinding(t *testing.T) {
	f, _ := ParseFlow("tcp", "outgoing", "192.0.2.1:2345", "198.51.100.2:443")
	broker := Process{PID: 7, Start: "10", UID: 1000, NetNS: "n", MountNS: "m", ExecutableRevision: "broker-rev", Application: Application{Prefix: "/a"}}
	app := Application{Kind: "wine", Executable: "/path/alpha.exe", Revision: "revision", Prefix: "/a"}
	app.Key = ApplicationKey(1000, app)
	baseline := Attribution{Fingerprint: "native-bookends", ReasonCode: ReasonProcessVisibilityIncomplete, Owners: []Process{broker}, diagnosticIssues: []string{"descriptor_unreadable", "holder_census_incomplete"}, DescriptorReadFailure: &DescriptorReadFailure{Errno: syscall.EACCES}}
	report := WineConnectionReport{Application: app, Generation: "one", Cookie: "cookie", UID: 1000, BrokerPID: 7, BrokerStart: "10", Row: WindowsOwner{PID: 9, Created: 600}}
	a := baseline
	a.bindWineReport(f, &report, &broker)
	if a.ReportedWine == nil || a.Principal() != nil || a.Application != nil {
		t.Fatal("expected a report with no application permission authority")
	}
	table := baseline
	table.DescriptorReadFailure = nil
	table.diagnosticIssues = []string{"fd_table_unreadable", "holder_census_incomplete"}
	table.bindWineReport(f, &report, &broker)
	if table.ReportedWine == nil || !table.ReportedWine.TemporaryOnly {
		t.Fatal("unscoped table failures cannot use a saved rule")
	}
	table.singleUnreadableTable = true
	table.bindWineReport(f, &report, &broker)
	if table.ReportedWine == nil || !table.ReportedWine.UnreadableHolderTable || table.ReportedWine.TemporaryOnly || table.Fingerprint == a.Fingerprint || table.Principal() != nil {
		t.Fatal("table failure must yield a distinct unreadable-table report")
	}
	for _, change := range []func(*Attribution){
		func(v *Attribution) { v.diagnosticIssues = append(v.diagnosticIssues, "holder_groups_changed") },
		func(v *Attribution) { v.diagnosticIssues = []string{"holder_census_incomplete"} },
		func(v *Attribution) {
			v.diagnosticIssues = []string{"fd_table_unreadable", "recheck_budget", "holder_census_incomplete"}
		},
		func(v *Attribution) {
			v.Owners = append(v.Owners, Process{PID: 8, Application: Application{Executable: "/path/beta.exe"}})
		},
		func(v *Attribution) {
			v.Owners = append(v.Owners, Process{PID: 8, Application: Application{Executable: app.Executable, Prefix: "/b"}})
		},
	} {
		v := table
		v.ReportedWine = nil
		change(&v)
		v.bindWineReport(f, &report, &broker)
		if v.ReportedWine != nil {
			t.Fatal("conflicting or insufficient evidence prompted")
		}
	}
	for _, edit := range []func(*WineConnectionReport){func(r *WineConnectionReport) { r.Cookie = "other" }, func(r *WineConnectionReport) { r.Generation = "two" }, func(r *WineConnectionReport) { r.Row.Created++ }, func(r *WineConnectionReport) { r.Application.Prefix = "/b" }, func(r *WineConnectionReport) { r.Application.Executable = "/path/beta.exe" }} {
		changed := report
		edit(&changed)
		v := baseline
		v.bindWineReport(f, &changed, &broker)
		if v.Fingerprint == a.Fingerprint {
			t.Fatal("changed report retained binding")
		}
	}
	for _, edit := range []func(*Attribution){func(a *Attribution) { a.DescriptorReadFailure = nil }, func(a *Attribution) { a.DescriptorReadFailure = &DescriptorReadFailure{Errno: syscall.ENOENT} }, func(a *Attribution) { a.diagnosticIssues = []string{"descriptor_unreadable", "time_limit"} }, func(a *Attribution) { a.Fingerprint = "" }, func(a *Attribution) { a.Owners = []Process{broker, {PID: 8}} }} {
		v := baseline
		edit(&v)
		v.bindWineReport(f, &report, &broker)
		if v.ReportedWine != nil {
			t.Fatal("ambiguous request reached consent")
		}
	}
}

func TestWineAlwaysIncompleteHolderEvidence(t *testing.T) {
	f, _ := ParseFlow("tcp", "outgoing", "192.0.2.1:2345", "198.51.100.2:443")
	f.NetNS = "n"
	b := Process{PID: 7, Start: "10", UID: 1000, NetNS: "n", MountNS: "m", Application: Application{Prefix: "/a"}}
	app := Application{Kind: "wine", Executable: "/path/alpha.exe", Revision: "v1", Prefix: "/a"}
	app.Key = ApplicationKey(b.UID, app)
	s := Socket{Family: syscall.AF_INET, Protocol: "tcp", Local: f.Local, Remote: f.Remote, UID: b.UID, State: 2, Cookie: "1234567890abcdef", NetNS: f.NetNS, Inode: 50}
	row := WindowsOwner{PID: 9, Created: 600, Image: "Z:/path/alpha.exe", State: 3, Family: 4, Address: f.Local.Addr().String(), Port: f.Local.Port(), RemoteAddress: f.Remote.Addr().String(), RemotePort: f.Remote.Port()}
	report := WineConnectionReport{Application: app, Generation: "one", Cookie: s.Cookie, UID: b.UID, BrokerPID: b.PID, BrokerStart: b.Start, Row: row}
	for _, issue := range []string{"descriptor_unreadable", "fd_table_unreadable"} {
		a := Attribution{Fingerprint: "native-bookends", ReasonCode: ReasonProcessVisibilityIncomplete, Owners: []Process{b}, Sockets: []Socket{s}, diagnosticIssues: []string{issue, "holder_census_incomplete"}}
		if issue == "descriptor_unreadable" {
			a.DescriptorReadFailure = &DescriptorReadFailure{Errno: syscall.EACCES}
		} else {
			a.singleUnreadableTable = true
		}
		a.bindWineReport(f, &report, &b)
		if !a.ValidWineAlwaysReport(f) {
			t.Fatal("expected current report", issue)
		}
		for name, edit := range map[string]func(*Attribution){
			"partial":              func(x *Attribution) { x.diagnosticIssues = nil },
			"extra holder":         func(x *Attribution) { x.Owners = append(x.Owners, Process{PID: 8}) },
			"wrong cookie":         func(x *Attribution) { x.ReportedWine.Cookie = "other" },
			"broker":               func(x *Attribution) { x.ReportedWine.BrokerStart = "different" },
			"scope":                func(x *Attribution) { x.ReportedWine.TemporaryOnly = true },
			"connection only":      func(x *Attribution) { x.ReportedWine.ConnectionOnly = true },
			"wrong tuple":          func(x *Attribution) { x.ReportedWine.Row.Port++ },
			"lost observer":        func(x *Attribution) { x.ReportedWine.Generation = "" },
			"more than one socket": func(x *Attribution) { x.Sockets = append(x.Sockets, s) },
			"changed table":        func(x *Attribution) { x.ReportedWine.UnreadableHolderTable = !x.ReportedWine.UnreadableHolderTable },
		} {
			bad := a
			copy := *a.ReportedWine
			bad.ReportedWine = &copy
			edit(&bad)
			if bad.ValidWineAlwaysReport(f) {
				t.Errorf("%s: accepted %s", issue, name)
			}
		}
	}
}
