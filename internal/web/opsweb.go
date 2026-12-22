package web

import (
	"fmt"
	"net/http"

	"github.com/max-zit/watchzit/internal/netops"
	"github.com/max-zit/watchzit/internal/store"
)

// The console side of network actions: the switch in the settings, and on
// the device page the switch, the login and the newest actions.

func sprintf(format string, args ...any) string {
	if len(args) == 0 {
		return format
	}
	return fmt.Sprintf(format, args...)
}

func (s *Server) handleNetOpsSave(w http.ResponseWriter, r *http.Request) {
	x := NetOpsSettings{Enabled: r.FormValue("enabled") == "1"}
	if err := s.store.SetSetting(r.Context(), settingNetOps, x); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "settings.net_ops", "settings", "network actions from the API: allowed %v", x.Enabled)
	s.redirect(w, r, "/settings/security#net-ops", "Saved.")
}

// deviceOps is the Network actions section of the device page.
type deviceOps struct {
	Global  bool // the switch in the settings
	Access  *store.DeviceOps
	Ready   bool // the backup is set up, on a supported device, with its host key
	Actions []*store.NetOp
}

func (s *Server) deviceOpsOf(r *http.Request, d *store.Device, b *store.DeviceBackup) (*deviceOps, error) {
	x := &deviceOps{Global: s.NetOpsAllowed(r.Context()), Ready: opsReady(b)}
	var err error
	if x.Access, err = s.store.DeviceOpsOf(r.Context(), d.ID); err != nil {
		return nil, err
	}
	x.Access.Secret = "" // the page never needs it
	x.Actions, err = s.store.NetOps(r.Context(), d.ID, 10)
	return x, err
}

func opsReady(b *store.DeviceBackup) bool {
	return b != nil && b.HostKey != "" && netops.Supports(b.Method, netops.Backup)
}

func (s *Server) handleDeviceOpsSave(w http.ResponseWriter, r *http.Request) {
	d := s.loadDevice(w, r)
	if d == nil {
		return
	}
	back := "/devices/" + opTarget(d.ID)[len("device:"):] + "#ops"
	o := store.DeviceOps{DeviceID: d.ID, Allowed: r.FormValue("allowed") == "1", User: r.FormValue("user"), Secret: r.FormValue("secret")}
	if o.Allowed {
		if b, err := s.store.DeviceBackupOf(r.Context(), d.ID); err != nil || !opsReady(b) {
			s.redirectErr(w, r, back, "First set up the configuration backup of this MikroTik or Cisco IOS device and run it once.")
			return
		}
	}
	clear := r.FormValue("clear_secret") == "1"
	if err := s.store.SaveDeviceOps(r.Context(), o, clear); err != nil {
		s.redirectErr(w, r, back, storeErr(err))
		return
	}
	login := "kept"
	switch {
	case clear:
		login = "removed"
	case o.Secret != "":
		login = "set"
	}
	s.audit(r, "device.ops", opTarget(d.ID), "network actions on %s: allowed %v, login %s", d.Name, o.Allowed, login)
	s.redirect(w, r, back, "Saved.")
}

// auditOpsOff records that a change switched the network actions of a
// device off (the store does it); was is how they were before.
func (s *Server) auditOpsOff(r *http.Request, dev int64, was *store.DeviceOps, why string) {
	if was != nil && was.Allowed {
		s.audit(r, "device.ops", opTarget(dev), "network actions switched off: %s", why)
	}
}

// opStates name the states of an action.
var opStates = map[string]string{
	store.OpQueued:      "Waiting",
	store.OpRunning:     "Running",
	store.OpDone:        "Done",
	store.OpFailed:      "Failed",
	store.OpReverted:    "Undone",
	store.OpInterrupted: "Interrupted",
}

func init() {
	funcs["opState"] = func(p *Page, st string) string { return p.T(opStates[st]) }
	funcs["opWhat"] = func(o *store.NetOp) string {
		if o.Params.Port != "" {
			return o.Op + " " + o.Params.Port
		}
		return o.Op
	}
}
