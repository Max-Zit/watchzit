package poller

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/max-zit/watchzit/internal/snmp"
	"github.com/max-zit/watchzit/internal/snmpmon"
	"github.com/max-zit/watchzit/internal/store"
)

// ifSearchEvery is how often an interface that is not at its index and was
// not found elsewhere is looked for again (it was renamed or is gone, or
// its name is not the only one): the search walks the names of all
// interfaces.
const ifSearchEvery = 5 * time.Minute

type ifSearched struct {
	at   time.Time
	name string // what was at the index then
}

// followInterface looks for the interface of a check by its name when the
// device has another one, or none, at the check's index: interfaces are
// renumbered by a restart or a new card. It returns the check with the new
// index and its reading. When it is nowhere, the interface at the index is
// either the same one renamed (its reading counts, with the new name) or
// another one that took the index (an error: ours is gone).
func (p *Poller) followInterface(ctx context.Context, cl *snmp.Client, c *store.Check, r snmpmon.Reading, err error, o *outcome) (*store.Check, snmpmon.Reading, error) {
	if !r.OtherIf {
		if err != nil {
			return c, r, err
		}
		p.mu.Lock()
		delete(p.ifSearch, c.ID)
		p.mu.Unlock()
		if !c.Params.IfGone {
			return c, r, nil
		}
		if r.IfAt == "" { // names not read this time
			return c, r, InterfaceNotFound(c.Params.IfName)
		}
		np := c.Params
		np.IfGone = false
		return p.moveCheck(ctx, c, np), r, nil // back at its index
	}
	p.mu.Lock()
	last, searched := p.ifSearch[c.ID]
	now := p.now()
	due := !searched || last.name != r.IfAt || now.Sub(last.at) >= ifSearchEvery
	if due {
		p.ifSearch[c.ID] = ifSearched{at: now, name: r.IfAt}
	}
	p.mu.Unlock()
	if due {
		if nc, nr := p.findMoved(ctx, cl, c); nc != nil {
			return nc, nr, nil
		}
	}
	if err != nil {
		return c, r, err // nothing at the index
	}
	if due && !c.Params.IfGone {
		mac := snmpmon.InterfaceMAC(ctx, cl, c.Params.IfIndex)
		if p.store == nil {
			o.ifAt, o.ifMAC, o.name = r.IfAt, mac, c.Params.IfName // the console has the interface table
		} else if gone, gerr := p.store.InterfaceTaken(ctx, c.ID, c.Params.IfName, r.IfAt, mac); gerr != nil {
			p.log.Warn("poller: cannot compare the interfaces", "check", c.ID, "err", gerr)
		} else if gone {
			p.log.Info("poller: interface is gone, another one has its index", "check", c.ID, "device", c.Device, "name", c.Params.IfName, "index", c.Params.IfIndex, "other", r.IfAt)
			p.Renumbered(ctx, c.DeviceID, r.IfAt, c.Params.IfIndex)
			nc := *c
			nc.Params.IfGone = true
			p.swapCheck(c, &nc)
			c = &nc
		}
	}
	if c.Params.IfGone {
		return c, r, InterfaceNotFound(c.Params.IfName)
	}
	r.Text += ", now called " + r.IfAt
	return c, r, nil
}

// InterfaceNotFound is the result of a check whose interface is gone.
func InterfaceNotFound(name string) error {
	return fmt.Errorf("interface %s not found on the device", name)
}

// findMoved searches the interface of a check by its name and reads it at
// its new index (nil: not found, or moving right now).
func (p *Poller) findMoved(ctx context.Context, cl *snmp.Client, c *store.Check) (*store.Check, snmpmon.Reading) {
	idx, err := snmpmon.FindInterface(ctx, cl, c.Params.IfName)
	if err != nil || idx == 0 || idx == c.Params.IfIndex {
		p.log.Debug("poller: interface not found by its name", "check", c.ID, "name", c.Params.IfName, "err", err)
		return nil, snmpmon.Reading{}
	}
	nc := *c
	nc.Params.IfIndex, nc.Params.IfGone = idx, false
	r, err := snmpmon.Poll(ctx, cl, &nc)
	if err != nil || r.OtherIf {
		return nil, r // the next search sees it settled
	}
	p.log.Info("poller: interface has a new index", "check", c.ID, "device", c.Device, "name", c.Params.IfName, "old", c.Params.IfIndex, "new", idx)
	p.mu.Lock()
	delete(p.ifSearch, c.ID)
	p.mu.Unlock()
	return p.moveCheck(ctx, c, nc.Params), r
}

// indexOf is the name and the index of what an interface or storage check
// watches.
func indexOf(c *store.Check) (string, int) {
	if c.Type == store.CheckSNMPStor {
		return c.Params.Descr, c.Params.Index
	}
	return c.Params.IfName, c.Params.IfIndex
}

// moveCheck returns the check with the index its interface or storage has
// now, and saves it; a collector tells the console (tellMoved).
func (p *Poller) moveCheck(ctx context.Context, c *store.Check, np store.CheckParams) *store.Check {
	nc := *c
	nc.Params = np
	name, idx := indexOf(&nc)
	p.swapCheck(c, &nc)
	if p.store == nil {
		p.mu.Lock()
		if e := p.entries[c.ID]; e != nil && e.c == &nc {
			e.index = idx
		}
		p.mu.Unlock()
	} else if _, err := p.store.SetCheckIndex(ctx, c.ID, name, idx); err != nil {
		p.log.Warn("poller: cannot save the new index of an interface or storage", "check", c.ID, "err", err)
	} else if c.Type == store.CheckSNMPIf {
		p.Renumbered(ctx, c.DeviceID, name, idx)
	}
	return &nc
}

// renumberedWait lets the other checks of the device and a device that is
// still starting come along before its table is read.
const renumberedWait = 10 * time.Second

// Renumbered has the interface table of a device read again shortly, unless
// it has the interface at its new index already. Maps, port tiles and the
// links of maps go by the numbers in the table.
func (p *Poller) Renumbered(ctx context.Context, deviceID int64, name string, index int) {
	ifs, err := p.store.Interfaces(ctx, deviceID)
	if err == nil && slices.ContainsFunc(ifs, func(i store.Interface) bool { return i.Index == index && i.IsCalled(name) }) {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.renumbered[deviceID]; !ok {
		p.renumbered[deviceID] = p.now().Add(renumberedWait)
	}
}

// dueRenumbered takes the devices whose table is to be read now.
func (p *Poller) dueRenumbered() []int64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	var ids []int64
	for id, at := range p.renumbered {
		if !p.now().Before(at) {
			ids = append(ids, id)
			delete(p.renumbered, id)
		}
	}
	return ids
}

// swapCheck replaces a check until the next load, unless it was changed
// meanwhile.
func (p *Poller) swapCheck(c, nc *store.Check) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if e := p.entries[c.ID]; e != nil && e.c == c {
		e.c = nc
	}
}

// tellMoved adds the index a collector found for a check's interface or
// storage, or the spanning tree root it saw, to its result, until the console
// has sent it back.
func (p *Poller) tellMoved(c *store.Check, o *outcome) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if e := p.entries[c.ID]; e != nil && e.index != 0 {
		o.name, _ = indexOf(c)
		o.index = e.index
	}
	if e := p.entries[c.ID]; e != nil {
		o.root = e.root
	}
}

// keepRoot remembers the root bridge a spanning tree check saw, so the next
// run compares with it: in the database, or on a collector in memory and
// with the results (tellMoved).
func (p *Poller) keepRoot(ctx context.Context, c *store.Check, np store.CheckParams) {
	if p.store != nil {
		if _, err := p.store.SetCheckRoot(ctx, c.ID, np.Root); err != nil {
			p.log.Warn("poller: cannot save the root bridge of a check", "check", c.ID, "err", err)
		}
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	// the console may have sent the checks again during the run
	if e := p.entries[c.ID]; e != nil && e.c.Type == c.Type && e.c.Address == c.Address {
		nc := *e.c
		nc.Params.Root = np.Root
		e.c, e.root = &nc, np.Root
	}
}
