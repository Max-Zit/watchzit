package logrecv

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"runtime"
	"strings"
	"testing"
	"time"
)

var (
	device   = netip.MustParseAddr("127.0.0.1") // memStore has it
	stranger = netip.MustParseAddr("192.0.2.66")
)

func floodReceiver(st *memStore) (*Receiver, *time.Time) {
	r := New(st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	r.SetClock(func() time.Time { return now })
	r.cfg = Config{Syslog: true, Unknown: true}
	return r, &now
}

// TestUnknownFlood: messages of addresses no device has are limited per
// minute and in the queue, those of devices are not touched by it.
func TestUnknownFlood(t *testing.T) {
	st := &memStore{}
	r, now := floodReceiver(st)
	ctx := context.Background()
	send := func(from netip.Addr, n int) {
		for range n {
			r.take(nil, false, from, nil, []byte("<14>x: y"))
		}
	}
	counts := func() (known, unknown int) {
		for _, m := range st.got {
			if m.DeviceID != 0 {
				known++
			} else {
				unknown++
			}
		}
		st.got = nil
		return known, unknown
	}
	// until the devices are known, nobody is a stranger
	r.refresh(ctx, false)
	send(stranger, MaxUnknown+10)
	if r.DroppedUnknown() != 0 {
		t.Fatal("dropped before the devices added by name were known")
	}
	_ = r.Flush(ctx)
	counts()

	r.Refresh(ctx)
	send(stranger, MaxUnknown+10)
	send(device, 500)
	_ = r.Flush(ctx)
	if k, u := counts(); k != 500 || u != MaxUnknown || r.DroppedUnknown() != 10 {
		t.Fatalf("%d of devices, %d of others, %d dropped", k, u, r.DroppedUnknown())
	}
	send(stranger, 1) // the same minute
	*now = now.Add(time.Minute)
	send(stranger, 1)
	_ = r.Flush(ctx)
	if _, u := counts(); u != 1 || r.DroppedUnknown() != 11 {
		t.Fatalf("the next minute: %d, %d dropped", u, r.DroppedUnknown())
	}

	// the database is away for minutes: a whole queue is left for devices
	st.err = errors.New("no database")
	for range 4 {
		*now = now.Add(time.Minute)
		send(stranger, MaxUnknown)
		_ = r.Flush(ctx)
	}
	send(device, maxQueue)
	if _, _, dropped, _ := r.Status(); dropped != 0 {
		t.Fatalf("%d messages of devices dropped", dropped)
	}
	send(device, 1)
	if _, _, dropped, _ := r.Status(); dropped != 1 {
		t.Fatalf("the queue has no end: %d dropped", dropped)
	}
	st.err = nil
	_ = r.Flush(ctx)
	if k, u := counts(); k != maxQueue || u != maxStrange {
		t.Fatalf("stored %d of devices, %d of others", k, u)
	}
	if r.waiting != 0 || r.strange != 0 {
		t.Fatalf("still counted: %d, %d", r.waiting, r.strange)
	}
}

// TestWaitingMessagesAreShort: what waits for the database is cut, and does
// not keep the datagram it came in.
func TestWaitingMessagesAreShort(t *testing.T) {
	r, _ := floodReceiver(&memStore{})
	heap := func() uint64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	before := heap()
	b := []byte("<14>1 2026-10-30T12:00:00Z " + strings.Repeat("h", 300) + " " + strings.Repeat("t", 300) + " - - - " + strings.Repeat("é", 30000))
	for range 1000 {
		r.take(nil, false, device, nil, b)
	}
	if grown := heap() - before; grown > 12<<20 {
		t.Errorf("1,000 messages hold %d MB", grown>>20)
	}
	m := r.queue[0]
	if len(m.Host) != 200 || len(m.Tag) != 100 || len(m.Message) != 4000 {
		t.Errorf("host %d, tag %d, message %d bytes", len(m.Host), len(m.Tag), len(m.Message))
	}
	runtime.KeepAlive(r)
}
