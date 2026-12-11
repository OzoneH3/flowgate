package policy

import (
	"fmt"
	"path/filepath"

	"flowgate/internal/identity"
)

// This schema records explicit consent to sockets with incomplete Linux holder
// visibility. Older ordinary application Allows never imply this consent.
const WineConsentSchema = 8

const WineProcessConsentRequired = "wine-process-consent-required"

// WineHolderTableConsentSchema also covers a current Wine report when a Linux
// descriptor table could not be enumerated. Existing rules keep their scope.
const WineHolderTableConsentSchema = 9

// WineAlwaysConsentSchema additionally permits a fresh single-broker report
// when the executable revision on disk is known but the loaded image is not.
// Never infer that consent from an existing rule.
const WineAlwaysConsentSchema = 10

func (r Rule) IsWineConsent() bool {
	return r.Schema == WineConsentSchema || r.Schema == WineHolderTableConsentSchema || r.Schema == WineAlwaysConsentSchema
}

func (r Rule) validateWineConsent() error {
	f := r.Filter
	expected := Filter{WineReportedPrefix: f.WineReportedPrefix, Application: f.Application, Revision: f.Revision, UID: f.UID,
		Direction: "outgoing", Protocol: "tcp", NetworkZone: f.NetworkZone, ZoneModel: f.ZoneModel, RemotePort: f.RemotePort}
	app := identity.Application{Kind: "wine", Executable: r.Executable, Prefix: f.WineReportedPrefix}
	if !r.IsWineConsent() || r.ID == "" || r.Action != "allow" || r.Priority != 100 || r.Version == 0 ||
		r.Preset != nil || r.NetworkEndpoint || r.Invocation != nil || r.ShareWithRoot || r.RootApplication != "" ||
		f != expected || f.Revision == "" || f.RemotePort == 0 || (f.NetworkZone != "local" && f.NetworkZone != "internet") ||
		(f.ZoneModel != "" && f.ZoneModel != identity.AutomaticZoneModel) || !filepath.IsAbs(app.Prefix) || filepath.Clean(app.Prefix) != app.Prefix ||
		!filepath.IsAbs(r.Executable) || filepath.Clean(r.Executable) != r.Executable || identity.ApplicationKey(f.UID, app) != f.Application {
		return fmt.Errorf("invalid saved Wine consent scope")
	}
	return nil
}

// The resolver constructs ReportedWine only after an authenticated single-row
// observation and a same-socket recheck. A new process/session may match the
// saved setting, but its proof must come from this admission. A fully verified
// Wine application can also use this fallback after ordinary policy is checked.
func (r Rule) wineConsentApplies(f identity.Flow, a identity.Attribution, app *identity.Application) bool {
	if app.Kind != "wine" || app.Prefix != r.Filter.WineReportedPrefix || app.Executable != r.Executable ||
		f.NetNS == "" || f.NetworkScope.State != "known" || f.NetworkScope.Revision == "" ||
		r.Filter.ZoneModel == "" && f.NetworkScope.Source == identity.AutomaticZoneModel || a.Fingerprint == "" {
		return false
	}
	if report := a.ReportedWine; report != nil {
		if r.Schema == WineAlwaysConsentSchema {
			return a.ValidWineAlwaysReport(f)
		}
		if report.UnreadableHolderTable && r.Schema != WineHolderTableConsentSchema {
			return false
		}
		return !report.ExistingConsentOnly && !report.ConnectionOnly && !report.TemporaryOnly && report.Cookie != "" && report.Generation != "" && report.BrokerPID > 0 && report.BrokerStart != "" && report.Row.PID > 0 && report.Row.Created > 0
	}
	return a.VisibilityComplete && a.Application != nil
}
