package web

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/max-zit/watchzit/internal/flow"
	"github.com/max-zit/watchzit/internal/logrecv"
)

// ReceiverListen holds the receiver addresses given on the server's command
// line (-syslog-listen, -trap-listen, -netflow-listen, -sflow-listen or the
// WATCHZIT_*_LISTEN variables). When any of them is set, they alone decide
// which receivers run and where (one that is not set is off), so a container
// platform that publishes the ports sets them in one place; the console then
// shows those settings as set by the server.
type ReceiverListen struct {
	Syslog, Trap, NetFlow, SFlow string
}

// Set reports whether the command line decides the receivers.
func (l ReceiverListen) Set() bool {
	return l.Syslog != "" || l.Trap != "" || l.NetFlow != "" || l.SFlow != ""
}

// ParseListen reads a listen address: "514", ":514", "0.0.0.0:514" or
// "[::]:514". It returns the host (empty: all addresses) and the port.
func ParseListen(s string) (string, int, error) {
	s = strings.TrimSpace(s)
	host, port := "", s
	if strings.Contains(s, ":") {
		h, p, err := net.SplitHostPort(s)
		if err != nil {
			return "", 0, err
		}
		host, port = h, p
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return "", 0, errors.New("the port must be 1–65535")
	}
	if host != "" && net.ParseIP(host) == nil {
		return "", 0, fmt.Errorf("the host must be an IP address")
	}
	return host, n, nil
}

// Validate checks every address that is set, and that no two receivers
// share a port.
func (l ReceiverListen) Validate() error {
	seen := map[int]string{}
	for _, x := range []struct{ name, v string }{{"syslog", l.Syslog}, {"trap", l.Trap}, {"netflow", l.NetFlow}, {"sflow", l.SFlow}} {
		if x.v == "" {
			continue
		}
		_, p, err := ParseListen(x.v)
		if err != nil {
			return fmt.Errorf("-%s-listen %s: %w", x.name, x.v, err)
		}
		if o, ok := seen[p]; ok {
			return fmt.Errorf("-%s-listen and -%s-listen use the same port", x.name, o)
		}
		seen[p] = x.name
	}
	return nil
}

// applyLogs puts the command-line addresses into the syslog and trap
// settings.
func (l ReceiverListen) applyLogs(c *logrecv.Config) {
	if !l.Set() {
		return
	}
	c.Syslog, c.Traps = l.Syslog != "", l.Trap != ""
	if c.Syslog {
		c.SyslogHost, c.SyslogPort, _ = ParseListen(l.Syslog)
	}
	if c.Traps {
		c.TrapHost, c.TrapPort, _ = ParseListen(l.Trap)
	}
}

// applyFlows puts the command-line addresses into the flow settings; a
// protocol without an address is not received.
func (l ReceiverListen) applyFlows(c *flow.Config) {
	if !l.Set() {
		return
	}
	c.Enabled = l.NetFlow != "" || l.SFlow != ""
	c.NetFlowHost, c.NetFlowPort, c.SFlowHost, c.SFlowPort = "", 0, "", 0
	if l.NetFlow != "" {
		c.NetFlowHost, c.NetFlowPort, _ = ParseListen(l.NetFlow)
	}
	if l.SFlow != "" {
		c.SFlowHost, c.SFlowPort, _ = ParseListen(l.SFlow)
	}
}
