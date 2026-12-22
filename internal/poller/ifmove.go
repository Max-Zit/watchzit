package poller

import (
	"context"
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

// followInterface looks for the interface of a check by its name when the
// device has another one, or none, at the check's index: interfaces are
// renumbered by a restart or a new card. It returns the check with the new
// index and its reading, else what it was given (the index is kept).
func (p *Poller) followInterface(ctx context.Context, cl *snmp.Client, c *store.Check, r snmpmon.Reading, err error) (*store.Check, snmpmon.Reading, error) {
	p.mu.Lock()
	last, searched := p.ifSearch[c.ID]
	if !r.OtherIf {
		if err == nil {
			delete(p.ifSearch, c.ID)
		}
		p.mu.Unlock()
		return c, r, err
	}
	now := p.now()
	if searched && now.Sub(last) < ifSearchEvery {
		p.mu.Unlock()
		return c, r, err
	}
	p.ifSearch[c.ID] = now
	p.mu.Unlock()

	idx, ferr := snmpmon.FindInterface(ctx, cl, c.Params.IfName)
	if ferr != nil || idx == 0 || idx == c.Params.IfIndex {
		p.log.Debug("poller: interface not found by its name", "check", c.ID, "name", c.Params.IfName, "err", ferr)
		return c, r, err
	}
	nc := *c
	nc.Params.IfIndex = idx
	nr, nerr := snmpmon.Poll(ctx, cl, &nc)
	if nerr != nil || nr.OtherIf {
		return c, r, err // moving right now: the next search sees it settled
	}
	p.log.Info("poller: interface has a new index", "check", c.ID, "device", c.Device, "name", c.Params.IfName, "old", c.Params.IfIndex, "new", idx)
	p.mu.Lock()
	delete(p.ifSearch, c.ID)
	if e := p.entries[c.ID]; e != nil && e.c == c { // not changed meanwhile
		e.c = &nc
		if p.store == nil {
			e.ifIndex = idx // the console saves it, see RemoteResult
		}
	}
	p.mu.Unlock()
	if p.store != nil {
		if _, err := p.store.SetCheckInterface(ctx, c.ID, c.Params.IfName, idx); err != nil {
			p.log.Warn("poller: cannot save the new index of an interface", "check", c.ID, "err", err)
		}
	}
	return &nc, nr, nil
}

// movedTo is the index a collector found for a check's interface and the
// console has not sent back yet (0: none).
func (p *Poller) movedTo(id int64) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if e := p.entries[id]; e != nil {
		return e.ifIndex
	}
	return 0
}
