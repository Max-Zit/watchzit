package agent

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/proto"
)

// TestEventReader: each message is sent once, a failed read is tried again
// from the same point, and one report carries at most maxEvents.
func TestEventReader(t *testing.T) {
	start := time.Now().Add(-time.Minute)
	var evs []proto.Event
	var fail bool
	r := &EventReader{since: start, read: func(context.Context, time.Time) ([]proto.Event, error) {
		if fail {
			return nil, errors.New("journal busy")
		}
		return evs, nil
	}}
	evs = []proto.Event{{Time: start.Add(-time.Second), Message: "old"}, {Time: start.Add(10 * time.Second), Message: "disk error"}}
	if got := r.Read(context.Background()); len(got) != 1 || got[0].Message != "disk error" {
		t.Fatalf("%+v", got)
	}
	fail = true
	before := r.since
	if got := r.Read(context.Background()); got != nil {
		t.Fatal("events from a failed read")
	}
	if !r.since.Equal(before) {
		t.Fatal("a failed read moved on")
	}
	fail, evs = false, nil
	r.since = r.since.Add(-time.Second)
	for i := 0; i < 150; i++ {
		evs = append(evs, proto.Event{Time: r.since.Add(time.Duration(i+1) * time.Microsecond), Message: "x"})
	}
	if got := r.Read(context.Background()); len(got) != maxEvents {
		t.Fatalf("%d events in one report", len(got))
	}
	if got := r.Read(context.Background()); len(got) != 0 {
		t.Fatalf("sent again: %d", len(got))
	}
}

// TestEventFromTheFuture: an entry written while the clock was wrong is not
// sent before its time, and hides no other.
func TestEventFromTheFuture(t *testing.T) {
	now := time.Now()
	future := proto.Event{Time: now.Add(24 * time.Hour), Message: "clock"}
	evs := []proto.Event{future}
	r := &EventReader{since: now.Add(-time.Minute), read: func(context.Context, time.Time) ([]proto.Event, error) { return evs, nil }}
	for i := range 3 {
		time.Sleep(5 * time.Millisecond)
		evs = []proto.Event{future, {Time: time.Now(), Message: "real"}, {Time: time.Now().Add(-time.Millisecond), Message: "before"}}
		if got := r.Read(context.Background()); len(got) != 2 || got[0].Message != "before" || got[1].Message != "real" {
			t.Fatalf("read %d: %+v", i, got)
		}
	}
}

// TestEventLengths: a full report of long messages fits into one message of
// the channel.
func TestEventLengths(t *testing.T) {
	now := time.Now()
	var evs []proto.Event
	for range maxEvents {
		evs = append(evs, proto.Event{Time: now, Message: strings.Repeat("\x01č", 60<<10), Source: strings.Repeat("s", 5000)})
	}
	r := &EventReader{since: now.Add(-time.Minute), read: func(context.Context, time.Time) ([]proto.Event, error) { return evs, nil }}
	b, err := json.Marshal(proto.Report{Events: r.Read(context.Background())})
	if err != nil || len(b) > proto.MaxMessageSize*3/4 {
		t.Fatalf("%v, %d bytes", err, len(b))
	}
}
