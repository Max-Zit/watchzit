package web_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/max-zit/watchzit/internal/web"
)

// TestParseListen: the forms an address may take, and what is refused.
func TestParseListen(t *testing.T) {
	for in, want := range map[string]struct {
		host string
		port int
	}{"514": {"", 514}, ":514": {"", 514}, "0.0.0.0:5514": {"0.0.0.0", 5514}, "[::]:162": {"::", 162}, " 2055 ": {"", 2055}} {
		h, p, err := web.ParseListen(in)
		if err != nil || h != want.host || p != want.port {
			t.Errorf("%q: %q %d %v", in, h, p, err)
		}
	}
	for _, bad := range []string{"", "0", "70000", ":x", "host.example:514", "1.2.3.4"} {
		if _, _, err := web.ParseListen(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if err := (web.ReceiverListen{Syslog: ":514", Trap: ":514"}).Validate(); err == nil {
		t.Error("two receivers on one port accepted")
	}
	if err := (web.ReceiverListen{Syslog: ":514", SFlow: "nope"}).Validate(); err == nil {
		t.Error("a bad address accepted")
	}
}

// TestReceiverListenFlags: with command-line addresses the receivers run
// where they say (one without an address is off, whatever the console has
// saved), the settings pages lock those fields, and saving there keeps the
// other settings without touching the saved receivers.
func TestReceiverListenFlags(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c, _ := e.setupAdmin("192.168.1.10")
	// saved in the console before: traps on, flows on with both protocols
	c.post("/settings/logs", "traps", "1", "syslog_port", "514", "trap_port", "15162", "keep_days", "30")
	c.post("/settings/flows", "enabled", "1", "netflow_port", "2055", "sflow_port", "6343", "keep_days", "7")

	e.srv.Receivers = web.ReceiverListen{Syslog: "127.0.0.1:15514", NetFlow: ":2056"}
	lc := e.srv.LogConfig(ctx)
	if !lc.Syslog || lc.SyslogPort != 15514 || lc.SyslogHost != "127.0.0.1" || lc.Traps {
		t.Fatalf("log config %+v", lc)
	}
	fc := e.srv.FlowConfig(ctx)
	if !fc.Enabled || fc.NetFlowPort != 2056 || fc.SFlowPort != 0 {
		t.Fatalf("flow config %+v", fc)
	}
	for _, p := range []string{"/settings/logs", "/settings/flows"} {
		b := c.get(p).body
		if !strings.Contains(b, "start options") || !strings.Contains(b, "disabled") {
			t.Errorf("%s does not show the fields as set by the server", p)
		}
	}
	// saving keeps the saved receivers and changes the rest
	if r := c.post("/settings/logs", "keep_days", "45", "unknown", "1"); r.code != http.StatusSeeOther {
		t.Fatalf("save: %d", r.code)
	}
	e.srv.Receivers = web.ReceiverListen{}
	lc = e.srv.LogConfig(ctx)
	if lc.KeepDays != 45 || lc.Syslog || !lc.Traps || lc.TrapPort != 15162 {
		t.Fatalf("saved log settings changed by the save: %+v", lc)
	}
	e.srv.Receivers = web.ReceiverListen{SFlow: ":6344"}
	if r := c.post("/settings/flows", "keep_days", "9"); r.code != http.StatusSeeOther {
		t.Fatalf("flow save: %d", r.code)
	}
	e.srv.Receivers = web.ReceiverListen{}
	if fc := e.srv.FlowConfig(ctx); fc.KeepDays != 9 || !fc.Enabled || fc.NetFlowPort != 2055 || fc.SFlowPort != 6343 {
		t.Fatalf("saved flow settings changed by the save: %+v", fc)
	}
}
