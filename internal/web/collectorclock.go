package web

import (
	"sync"
	"time"
)

// Results of a remote collector carry the times of its clock. What the
// console's clock is ahead of it is known from the time each batch carries
// (older collectors: from the agent reports of the machine), and is added
// to them: a result keeps its real age, also one queued during an outage.

const (
	clockShiftFrom = 5 * time.Second  // smaller differences are left alone
	clockSame      = 3 * time.Second  // two measurements that say the same
	clockLag       = time.Minute      // a message may have waited this long to be read
	clockKeep      = 10 * time.Minute // how long a smaller difference is believed over it
)

// clockOffsets are the differences by agent; they outlive its connection.
type clockOffsets struct {
	mu sync.Mutex
	m  map[int64]clockOffset
}

type clockOffset struct {
	off   time.Duration
	at    time.Time // last confirmed
	batch bool      // from a batch of results
}

// note takes a measurement: the console's time minus the agent's when a
// message is read. The way here makes it larger, never smaller, so a
// slightly larger one is not believed at once; one that says the same
// changes nothing (a batch sent twice must get the same times twice).
func (c *clockOffsets) note(agent int64, off time.Duration, now time.Time, batch bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	old, ok := c.m[agent]
	fresh := ok && now.Sub(old.at).Abs() < clockKeep
	diff := off - old.off
	switch {
	case fresh && old.batch && !batch:
		return // a report takes a while to make: less exact
	case ok && diff.Abs() < clockSame:
		off = old.off
	case fresh && diff > 0 && diff < clockLag && old.batch == batch:
		return
	}
	if c.m == nil {
		c.m = map[int64]clockOffset{}
	}
	c.m[agent] = clockOffset{off: off, at: now, batch: batch}
}

// of is what to add to the times of an agent; known: its clock was compared
// (at most a day ago, as long as results are queued).
func (c *clockOffsets) of(agent int64, now time.Time) (shift time.Duration, known bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	o, ok := c.m[agent]
	if !ok || now.Sub(o.at) > 25*time.Hour {
		return 0, false
	}
	if o.off.Abs() < clockShiftFrom {
		return 0, true
	}
	return o.off, true
}
