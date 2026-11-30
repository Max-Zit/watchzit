package poller

import (
	"context"
	"strings"

	"github.com/max-zit/watchzit/internal/checks"
	"github.com/max-zit/watchzit/internal/snmpmon"
	"github.com/max-zit/watchzit/internal/store"
)

// Spanning tree, port security and wireless controller checks: the tables
// they read go with the result (the console keeps them, also for remote
// collectors); new violations and access points that went away are
// counted here against the last run.

// switchMem is what the last run of a check read.
type switchMem struct {
	ports map[string]store.PortSecurity
	aps   map[string]bool // access points seen (a collector has no store)
}

func (p *Poller) memOf(id int64) *switchMem {
	if p.switchLast == nil {
		p.switchLast = map[int64]*switchMem{}
	}
	m := p.switchLast[id]
	if m == nil {
		m = &switchMem{aps: map[string]bool{}}
		p.switchLast[id] = m
	}
	return m
}

func violating(status string) bool {
	return status == store.PortSecShutdown || status == store.PortSecViolation
}

// newViolations counts the violations since the last run: what a counter
// added, or a port that newly reports a violation or was shut down. The
// first run after a start counts none.
func (p *Poller) newViolations(id int64, ps []store.PortSecurity) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	m := p.memOf(id)
	fresh := 0
	now := make(map[string]store.PortSecurity, len(ps))
	for _, x := range ps {
		now[x.Port] = x
		prev, ok := m.ports[x.Port]
		if m.ports == nil || !ok {
			continue
		}
		switch {
		case x.Violations > prev.Violations:
			fresh += int(x.Violations - prev.Violations)
		case violating(x.Status) && !violating(prev.Status):
			fresh++
		}
	}
	m.ports = now
	return fresh
}

// apCounts adds the known access points the controller no longer lists
// (as down) and counts them; clients is the controller's own total when
// it gives one.
func (p *Poller) apCounts(ctx context.Context, c *store.Check, aps []store.WirelessAP, clients int) (up, down, total int) {
	listed := map[string]bool{}
	sum := 0
	for _, a := range aps {
		listed[strings.ToLower(a.MAC)] = true
		if a.Up {
			up++
		} else {
			down++
		}
		sum += a.Clients
	}
	known := map[string]bool{}
	if p.store != nil {
		if old, err := p.store.WirelessAPs(ctx, c.DeviceID); err == nil {
			for _, a := range old {
				known[a.MAC] = true
			}
		}
	} else {
		p.mu.Lock()
		for mac := range p.memOf(c.ID).aps {
			known[mac] = true
		}
		for mac := range listed {
			p.memOf(c.ID).aps[mac] = true
		}
		p.mu.Unlock()
	}
	for mac := range known {
		if !listed[mac] {
			down++
		}
	}
	return up, down, max(sum, clients)
}

// keepSwitching puts what a spanning tree, port security or wireless
// check read into its result and samples its counts.
func (p *Poller) keepSwitching(ctx context.Context, c *store.Check, o *outcome, sample func(string, float64), stp []store.STPTree, ps []store.PortSecurity, src string, aps []store.WirelessAP, clients int) {
	switch c.Type {
	case store.CheckSNMPSTP:
		o.res.Switch = &store.SwitchDetail{STP: stp, STPRead: true}
	case store.CheckSNMPPortSec, store.CheckPortSec:
		sample("new_violations", float64(p.newViolations(c.ID, ps)))
		shutdown, secure, text := snmpmon.PortSecSummary(ps)
		sample("ports_shutdown", float64(shutdown))
		sample("secure_ports", float64(secure))
		o.res.Text = text
		if shutdown > 0 {
			o.res.Status = store.StatusDown
		} else {
			o.res.Status = store.StatusUp
		}
		o.res.Switch = &store.SwitchDetail{PortSec: ps, PortSecSource: src, PortSecRead: true}
	case store.CheckSNMPWLC, store.CheckWireless:
		up, down, total := p.apCounts(ctx, c, aps, clients)
		sample("aps_up", float64(up))
		sample("aps_down", float64(down))
		sample("clients", float64(total))
		o.res.Text = snmpmon.APSummary(up, down, total)
		o.res.Status = store.StatusUp
		o.res.Switch = &store.SwitchDetail{APs: aps, APsRead: true}
	}
}

// runSwitchAPI runs a port security or wireless check over a device API.
func (p *Poller) runSwitchAPI(ctx context.Context, c *store.Check, t checks.Target, o *outcome, sample func(string, float64)) {
	var r *checks.SwitchRead
	var err error
	if c.Type == store.CheckPortSec {
		r, err = checks.PortSecAPI(ctx, c.Params, t)
	} else {
		r, err = checks.WirelessAPI(ctx, c.Params, t)
	}
	if err != nil {
		o.res.Text = err.Error()
		return
	}
	p.keepSwitching(ctx, c, o, sample, nil, r.PortSec, r.Source, r.APs, r.Clients)
}
