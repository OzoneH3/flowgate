package identity

import (
	"path/filepath"
	"strings"
)

// WineSettingsIdentity identifies a configuration key only. Neither this bit
// nor Activity evidence can authorize a socket, a process or a firewall rule.
// Call only on Inspect results or a just-completed corroborated table census.
func wineSettingsKey(uid uint32, a Application) bool {
	return a.Kind == "wine" && a.Hosted == nil && a.Revision != "" &&
		filepath.IsAbs(a.Executable) && filepath.IsAbs(a.Prefix) && a.KeyPath() == a.Executable &&
		!strings.ContainsAny(a.Executable+a.Prefix, "|\x00") && a.Key == ApplicationKey(uid, a)
}

func (r RuntimeApplication) verifiedWineSetting(s Socket) bool {
	e := r.Evidence
	return r.DisplaySource == "" && r.DisplayVerifiedAt == "" && wineSettingsKey(r.UID, r.Application) &&
		e.UID == r.UID && r.UID == s.UID && e.Prefix == r.Application.Prefix && e.Generation != "" &&
		e.BrokerPID > 0 && e.BrokerStart != "" && s.Cookie != "" && e.SocketCookie == s.Cookie &&
		len(e.Owners) == 1 && e.Owners[0].PID > 0 && e.Owners[0].Created != 0 && e.Owners[0].Image != ""
}
