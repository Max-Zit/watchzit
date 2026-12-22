package web

import "net/netip"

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
