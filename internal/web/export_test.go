package web

import (
	"context"
	"net/netip"
	"time"

	"github.com/max-zit/watchzit/internal/netops"
	"github.com/max-zit/watchzit/internal/update"
)

// SetHosts replaces how device names are resolved and the ARP table of this
// server.
func SetHosts(resolve func(context.Context, string) (netip.Addr, error), arp map[netip.Addr]string) (undo func()) {
	r, a := resolveHost, localARP
	if resolve != nil {
		resolveHost = resolve
	}
	localARP = func() map[netip.Addr]string { return arp }
	return func() { resolveHost, localARP = r, a }
}

// AutoInstall is what the automatic update does in its hour with this
// version on offer.
func (s *Server) AutoInstall(ctx context.Context, version string) (wait bool) {
	s.upd.mu.Lock()
	s.upd.latest = &update.Manifest{Version: version}
	s.upd.mu.Unlock()
	return s.autoInstall(ctx)
}

// ParseARP reads /proc/net/arp.
var ParseARP = parseARP

// OpsResolve is the time for resolving all names.
const OpsResolve time.Duration = opsResolve

// SetLocalPath replaces how the server finds its own address and MACs.
func SetLocalPath(addr string, macs ...string) (undo func()) {
	old := localPath
	localPath = func(netip.Addr) (netip.Addr, []string) { a, _ := netip.ParseAddr(addr); return a, macs }
	return func() { localPath = old }
}

// SetChannelAPIs points Telegram, PagerDuty and Twilio at a test server.
func SetChannelAPIs(base string) {
	telegramAPI, pagerDutyAPI, twilioAPI = base+"/telegram", base+"/pagerduty", base+"/twilio"
}

// PortMayGoOff is the check before port.disable (nil: it may go off).
func (s *Server) PortMayGoOff(ctx context.Context, dev int64, port string) error {
	return s.PortMayGoOffSeen(ctx, dev, port, nil)
}

// PortMayGoOffSeen is the last check, with what the device tells.
func (s *Server) PortMayGoOffSeen(ctx context.Context, dev int64, port string, seen *netops.Seen) error {
	d, err := s.store.DeviceByID(ctx, dev)
	if err != nil {
		return err
	}
	b, err := s.store.DeviceBackupOf(ctx, dev)
	if err != nil {
		return err
	}
	return s.portMayGoOff(ctx, d, b, port, seen)
}

// RefusalCode is the code of a refused action ("error": another error).
func RefusalCode(err error) string {
	if r, ok := err.(*opRefusal); ok {
		return r.code
	}
	return "error"
}
