package web

import (
	"context"

	"net/netip"
)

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
	d, err := s.store.DeviceByID(ctx, dev)
	if err != nil {
		return err
	}
	b, err := s.store.DeviceBackupOf(ctx, dev)
	if err != nil {
		return err
	}
	return s.portMayGoOff(ctx, d, b, port, nil)
}
