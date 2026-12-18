package web

import (
	"strconv"
	"testing"
	"time"
)

// TestStepCounterKeepsOpenSessions: the wrong confirmations of a session
// are kept while it can be open, however many other sessions there are;
// entries of sessions that have ended are dropped.
func TestStepCounterKeepsOpenSessions(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	c := &stepCounter{now: func() time.Time { return now }}
	for i := 0; i < 4; i++ {
		c.reserve("victim")
	}
	// many other sessions (more than the old 10,000 wipe)
	for i := 0; i < 12000; i++ {
		c.reserve("s" + strconv.Itoa(i))
	}
	if n := c.reserve("victim"); n != 5 {
		t.Fatalf("victim's count %d, want 5", n)
	}
	// a day later the others are gone, a session still attempting is not
	now = now.Add(stepCountTTL - time.Minute)
	c.reserve("victim")
	now = now.Add(2 * time.Minute)
	c.reserve("new")
	c.mu.Lock()
	n := len(c.m)
	c.mu.Unlock()
	if n != 2 {
		t.Fatalf("%d entries left, want 2", n)
	}
	if got := c.reserve("victim"); got != 7 {
		t.Fatalf("victim's count %d, want 7", got)
	}
	c.release("victim")
	if got := c.reserve("victim"); got != 7 {
		t.Fatalf("after release %d, want 7", got)
	}
	c.clear("victim")
	if got := c.reserve("victim"); got != 1 {
		t.Fatalf("after clear %d", got)
	}
}
