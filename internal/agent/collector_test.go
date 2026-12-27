package agent

import (
	"encoding/json"
	"io"
	"log/slog"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/poller"
	"github.com/max-zit/watchzit/internal/proto"
	"github.com/max-zit/watchzit/internal/store"
)

// TestCollectorBuffer: results wait while the channel is down, in order,
// a failed send puts them back in front, and results older than a day or
// beyond the limit are dropped (the newest are kept).
func TestCollectorBuffer(t *testing.T) {
	now := time.Date(2026, 11, 4, 12, 0, 0, 0, time.UTC)
	c := newCollectorRun(quiet)
	c.now = func() time.Time { return now }
	res := func(id int64, at time.Time) poller.RemoteResult {
		return poller.RemoteResult{Result: store.CheckResult{CheckID: id, At: at, Status: store.StatusUp}}
	}
	c.add([]poller.RemoteResult{res(1, now.Add(-25*time.Hour)), res(2, now.Add(-2*time.Hour)), res(3, now.Add(-time.Hour))})
	select {
	case <-c.notify:
	default:
		t.Fatal("no notice of new results")
	}
	got := c.take(1)
	if len(got) != 1 || got[0].Result.CheckID != 2 {
		t.Fatalf("first: %+v (the day-old one must be dropped)", got)
	}
	c.putBack(got)
	if got := c.take(10); len(got) != 2 || got[0].Result.CheckID != 2 || got[1].Result.CheckID != 3 {
		t.Fatalf("after put back: %+v", got)
	}
	// the limit keeps the newest
	big := make([]poller.RemoteResult, collectorBufMax+5)
	for i := range big {
		big[i] = res(int64(i), now)
	}
	c.add(big)
	if n := c.waiting(); n != collectorBufMax {
		t.Fatalf("waiting %d", n)
	}
	if got := c.take(1); got[0].Result.CheckID != 5 {
		t.Fatalf("oldest kept %d", got[0].Result.CheckID)
	}
}

// TestCollectorAcks: batches stay until the console acknowledges them; a
// channel that ends puts the rest back in front, in order.
func TestCollectorAcks(t *testing.T) {
	c := newCollectorRun(quiet)
	now := time.Now()
	for i := int64(1); i <= 6; i++ {
		c.add([]poller.RemoteResult{{Result: store.CheckResult{CheckID: i, At: now}}})
	}
	s1, b1 := c.next(2, true)
	s2, b2 := c.next(2, true)
	if s1 != 1 || s2 != 2 || b1[0].Result.CheckID != 1 || b2[0].Result.CheckID != 3 {
		t.Fatalf("batches %d %d", s1, s2)
	}
	c.ack(1)
	c.requeue() // the channel died with batch 2 unacknowledged
	got := c.take(10)
	if len(got) != 4 || got[0].Result.CheckID != 3 || got[3].Result.CheckID != 6 {
		t.Fatalf("after requeue: %+v", got)
	}
	// without acknowledgements (an older console) nothing is kept
	c.add(got)
	if _, b := c.next(10, false); len(b) != 4 || len(c.sent) != 0 {
		t.Fatal("untracked send kept batches")
	}
}

// A result that cannot be sent goes away alone and does not come back;
// large results are spread over several messages.
func TestCollectorBatchFits(t *testing.T) {
	c := newCollectorRun(quiet)
	now := time.Now()
	add := func(id int64, val float64, text int) {
		c.add([]poller.RemoteResult{{Result: store.CheckResult{CheckID: id, At: now, Text: strings.Repeat("x", text), Values: map[string]float64{"v": val}}}})
	}
	add(1, math.NaN(), 0)
	add(2, 1, 0)
	add(3, math.Inf(1), 0)
	add(4, 1, proto.MaxMessageSize)
	for i := int64(5); i < 15; i++ {
		add(i, 1, 400<<10)
	}
	var got []int64
	for n := 0; ; n++ {
		seq, rs := c.next(collectorBatch, true)
		if len(rs) == 0 {
			if n < 5 {
				t.Fatalf("all in %d messages", n)
			}
			break
		}
		b, err := json.Marshal(c.message(seq, rs))
		if err != nil || len(b) > proto.MaxMessageSize/2 {
			t.Fatalf("message %d: %d bytes %v", n, len(b), err)
		}
		for _, r := range rs {
			got = append(got, r.Result.CheckID)
		}
	}
	if want := []int64{2, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14}; !slices.Equal(got, want) {
		t.Fatalf("sent %v", got)
	}
	c.requeue()
	if n := c.waiting(); n != 11 {
		t.Fatalf("%d waiting after the channel ended", n)
	}
	// nothing but results that cannot be sent: the ones after them still go
	c = newCollectorRun(quiet)
	for range collectorBatch {
		add(1, math.NaN(), 0)
	}
	add(2, 1, 0)
	if _, rs := c.next(collectorBatch, true); len(rs) != 1 || rs[0].Result.CheckID != 2 {
		t.Fatalf("after a batch of unusable ones: %d", len(rs))
	}
}

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// TestCollectorMessageTime: a batch carries the time of this machine, so
// the console can correct the times of the results.
func TestCollectorMessageTime(t *testing.T) {
	c := newCollectorRun(quiet)
	at := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return at }
	if m := c.message(3, []poller.RemoteResult{{}}); !m.Now.Equal(at) || m.Seq != 3 || len(m.Results) != 1 {
		t.Fatalf("%+v", m)
	}
}
