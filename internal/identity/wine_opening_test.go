package identity

import (
	"syscall"
	"testing"
	"time"
)

func openingCase(name, prefix string) (*WineObservers, Flow, Attribution, ActivitySnapshot) {
	f, _ := ParseFlow("tcp", "outgoing", "192.0.2.1:2345", "198.51.100.2:443")
	f.NetNS = "n"
	b := Process{PID: 7, Start: "10", UID: 1000, NetNS: "n", MountNS: "m", BootID: "boot", PIDNS: "pidns", Executable: "/bin/wineserver", ExecutableRevision: "v1", Application: Application{Kind: "wine-unresolved", Prefix: prefix}}
	app := Application{Kind: "wine", Executable: "/path/" + name, Revision: "pe-1", Prefix: prefix}
	app.Key = ApplicationKey(b.UID, app)
	s := Socket{Family: syscall.AF_INET, Protocol: "tcp", Local: f.Local, Remote: f.Remote, UID: b.UID, State: 2, Cookie: "1234567890abcdef", NetNS: f.NetNS, Inode: 50}
	owner := WindowsOwner{PID: 9, Created: 134415000000000033, Image: "Z:/path/" + name, State: 3, Family: 4, Address: f.Local.Addr().String(), Port: f.Local.Port(), RemoteAddress: f.Remote.Addr().String(), RemotePort: f.Remote.Port()}
	r := WineConnectionReport{Application: app, Generation: "one", Cookie: s.Cookie, UID: b.UID, BrokerPID: b.PID, BrokerStart: b.Start, Row: owner}
	a := Attribution{Fingerprint: "native-bookends", ReasonCode: ReasonProcessVisibilityIncomplete, Owners: []Process{b}, Sockets: []Socket{s}, diagnosticIssues: []string{"descriptor_unreadable", "holder_census_incomplete"}, DescriptorReadFailure: &DescriptorReadFailure{Errno: syscall.EACCES}}
	a.bindWineReport(f, &r, &b)
	ready := make(chan struct{})
	close(ready)
	m := &WineObservers{options: WineObserverOptions{UID: b.UID}, sessions: map[string]*observedWine{"7:10:v1:" + prefix: {broker: b, table: &WineTable{generation: "one"}, ready: ready}}}
	m.noteWineOpening(f, &a)
	s.State = 1
	snap := ActivitySnapshot{Started: time.Now(), Processes: map[string]ActivityProcess{
		"7:10": {ID: "7:10", PID: b.PID, Start: b.Start, UID: b.UID, NetNS: b.NetNS, MountNS: b.MountNS, BootID: b.BootID, PIDNS: b.PIDNS, Executable: b.Executable, ExecutableRevision: b.ExecutableRevision, Application: b.Application},
	}, Rows: []ActivityRow{{ID: activitySocketID(s), Socket: s, Owners: []string{"7:10"}, OwnershipCategory: "holder-metadata-unavailable"}}}
	return m, f, a, snap
}

func TestWineOpeningIsOnlyAnObservation(t *testing.T) {
	for _, tc := range []struct{ name, prefix string }{{"north.exe", "/a"}, {"south.exe", "/b"}, {"north.exe", "/b"}} {
		m, _, a, s := openingCase(tc.name, tc.prefix)
		m.admissionDemand.Add(1)
		m.AnnotateActivity(&s)
		row := s.Rows[0]
		o := row.WineOpening
		if o == nil || o.Name != tc.name || o.Prefix != tc.prefix || o.CreationTime != "134415000000000033" || o.Corroborated {
			t.Fatalf("missing or inaccurate opening %#v", o)
		}
		if a.Application != nil || a.Principal() != nil || row.DisplayApplication != nil || row.RuntimeApplication != nil || s.Complete || len(row.Owners) != 1 {
			t.Fatal("report changed authority")
		}
		o.Name = "changed"
		s.Rows[0].WineOpening = nil
		s.Rows[0].Socket.State = 8
		m.AnnotateActivity(&s)
		if s.Rows[0].WineOpening == nil || s.Rows[0].WineOpening.Name != tc.name {
			t.Fatal("lost original while closing")
		}
		s.Rows[0].WineOpening = nil
		m.annotateWineOpenings(&ActivitySnapshot{Started: time.Now()})
		m.annotateWineOpenings(&s)
		if s.Rows[0].WineOpening != nil {
			t.Fatal("borrowed from vanished socket")
		}
	}
}

func TestWineOpeningInvalidation(t *testing.T) {
	for _, change := range []string{"cookie", "inode", "namespace", "tuple", "state", "uid", "broker-start", "broker-revision", "boot", "mount", "prefix", "lost", "replaced", "foreign", "second-app", "other-prefix", "missing", "generation", "changed-process", "malformed", "other-window"} {
		t.Run(change, func(t *testing.T) {
			m, f, a, s := openingCase("north.exe", "/a")
			r := &s.Rows[0]
			b := s.Processes["7:10"]
			w := m.sessions["7:10:v1:/a"].table
			other := ActivityProcess{ID: "8:20", PID: 8, Start: "20", UID: 1000, MountNS: "m", NetNS: "n", Application: a.ReportedWine.Application}
			switch change {
			case "cookie":
				r.Socket.Cookie = "9876543210abcdef"
			case "inode":
				r.Socket.Inode++
			case "namespace":
				r.Socket.NetNS = "n2"
			case "tuple":
				r.Socket.Remote = r.Socket.Local
			case "state":
				r.Socket.State = 6
			case "uid":
				r.Socket.UID++
			case "broker-start":
				b.Start = "11"
			case "broker-revision":
				b.ExecutableRevision = "v2"
			case "boot":
				b.BootID = "boot2"
			case "mount":
				b.MountNS = "other"
			case "prefix":
				b.Application.Prefix = "/b"
			case "lost":
				w.lost.Store(true)
			case "replaced":
				delete(m.sessions, "7:10:v1:/a")
			case "generation":
				w.generation = "two"
			case "missing":
				r.Owners = nil
			case "foreign", "second-app", "other-prefix":
				if change == "foreign" {
					other.UID++
				}
				if change == "second-app" {
					other.Application.Executable = "/path/south.exe"
				}
				if change == "other-prefix" {
					other.Application.Prefix = "/b"
				}
				other.Application.Key = ApplicationKey(other.UID, other.Application)
				r.Owners = append(r.Owners, other.ID)
				s.Processes[other.ID] = other
			case "changed-process":
				a.ReportedWine.Row.Created++
				m.noteWineOpening(f, &a)
			case "malformed":
				m.activityDisplay.openings = nil
				a.ReportedWine.Row.Port++
				m.noteWineOpening(f, &a)
			case "other-window":
				s.Started = s.Started.Add(-time.Second)
			}
			s.Processes["7:10"] = b
			r.ID = activitySocketID(r.Socket)
			m.annotateWineOpenings(&s)
			if r.WineOpening != nil {
				t.Fatalf("borrowed opening on %s", change)
			}
		})
	}
}

func TestWineCorroboratedOpeningSharedHolderAndPartialSnapshot(t *testing.T) {
	m, f, a, s := openingCase("north.exe", "/a")
	report := a.ReportedWine
	a.ReportedWine = nil
	a.Application = &report.Application
	a.VisibilityComplete = true
	a.Status = "corroborated-runtime-table"
	a.freshConnectionProof = true
	a.Table = &TableEvidence{Generation: report.Generation, Prefix: "/a", UID: 1000, BrokerPID: 7, BrokerStart: "10", SocketCookie: report.Cookie, Owners: []WindowsOwner{report.Row}}
	m.activityDisplay.openings = nil
	m.noteWineOpening(f, &a)
	s.Started = time.Now()
	s.Processes["8:20"] = ActivityProcess{ID: "8:20", PID: 8, Start: "20", UID: 1000, MountNS: "m", NetNS: "n", Application: report.Application}
	r := &s.Rows[0]
	r.Owners = append(r.Owners, "8:20")
	r.OwnershipCategory = "shared"
	s.holderScanComplete = true
	if !activityAttribution(&s, *r).VisibilityComplete || activityAttribution(&s, ActivityRow{}).VisibilityComplete || s.Complete {
		t.Fatal("visibility leaked between unrelated rows")
	}
	m.annotateWineOpenings(&s)
	if r.WineOpening == nil || !r.WineOpening.Corroborated || r.RuntimeApplication != nil || len(r.Owners) != 2 {
		t.Fatal("missing or elevated historical evidence")
	}
	r.OwnershipCategory = "holder-metadata-unavailable"
	if activityAttribution(&s, *r).VisibilityComplete {
		t.Fatal("incomplete row promoted")
	}
	r.OwnershipCategory = "shared"
	s.holderScanComplete = false
	if activityAttribution(&s, *r).VisibilityComplete {
		t.Fatal("incomplete scan promoted")
	}
}
