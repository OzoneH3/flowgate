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
