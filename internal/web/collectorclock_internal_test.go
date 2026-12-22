package web

import (
	"testing"
	"time"
)

// TestClockOffsets: a message that waited to be read does not move the
// clock, a clock that was set does.
func TestClockOffsets(t *testing.T) {
	var c clockOffsets
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	for _, x := range []struct {
		what  string
		after time.Duration
		off   time.Duration
		batch bool
		want  time.Duration
	}{
		{"first", 0, 600 * time.Second, true, 600 * time.Second},
		{"a little slower to arrive", time.Second, 602 * time.Second, true, 600 * time.Second},
		{"waited", time.Second, 630 * time.Second, true, 600 * time.Second},
		{"a report", time.Second, 607 * time.Second, false, 600 * time.Second},
		{"faster than before", time.Second, 590 * time.Second, true, 590 * time.Second},
		{"the clock was put back", time.Second, 4200 * time.Second, true, 4200 * time.Second},
		{"the clock was put right", time.Second, time.Second, true, 0},
		{"slower for long", 11 * time.Minute, 30 * time.Second, true, 30 * time.Second},
	} {
		now = now.Add(x.after)
		c.note(1, x.off, now, x.batch)
		if got, known := c.of(1, now); got != x.want || !known {
			t.Errorf("%s: %v (%v), want %v", x.what, got, known, x.want)
		}
	}
	if _, known := c.of(2, now); known {
		t.Error("a clock never compared is known")
	}
	if _, known := c.of(1, now.Add(26*time.Hour)); known {
		t.Error("a comparison older than a day counts")
	}
}
