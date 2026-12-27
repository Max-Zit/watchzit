package store

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Devices can be added by name; what they send comes from an address.

// nameBook remembers the addresses of names.
type nameBook struct {
	mu sync.Mutex
	m  map[string]nameEntry
}

type nameEntry struct {
	addrs []netip.Addr
	at    time.Time // of the last look-up
}

const (
	nameFresh   = 50 * time.Second // syslog and flows ask each minute, one after the other
	nameTimeout = 10 * time.Second // for all names
)

// lookupName finds the addresses of a name (tests replace it).
var lookupName = func(ctx context.Context, name string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", name)
}

// SenderAddresses is DeviceAddresses with the present addresses of devices
// that were added by name. When a name cannot be looked up its last
// addresses stay; an address a device has itself goes before a name.
func (s *Store) SenderAddresses(ctx context.Context) (map[netip.Addr]int64, error) {
	out, err := s.DeviceAddresses(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.Query(ctx, `SELECT id, address FROM devices ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type named struct {
		id   int64
		name string
	}
	var ds []named
	for rows.Next() {
		var d named
		if err := rows.Scan(&d.id, &d.name); err != nil {
			return nil, err
		}
		d.name = strings.ToLower(strings.TrimSpace(d.name))
		if _, err := netip.ParseAddr(d.name); err != nil && d.name != "" {
			ds = append(ds, d)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	names := map[string]bool{}
	for _, d := range ds {
		names[d.name] = true
	}
	book := s.names.lookup(ctx, names)
	for _, d := range ds {
		for _, a := range book[d.name] {
			if _, taken := out[a]; !taken {
				out[a] = d.id
			}
		}
	}
	return out, nil
}

// lookup returns the addresses of names, looked up again when they are not
// fresh, a few at a time.
func (b *nameBook) lookup(ctx context.Context, names map[string]bool) map[string][]netip.Addr {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	if b.m == nil {
		b.m = map[string]nameEntry{}
	}
	for n := range b.m {
		if !names[n] {
			delete(b.m, n)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, nameTimeout)
	defer cancel()
	var wg sync.WaitGroup
	var mu sync.Mutex // b.m, while the look-ups run
	slots := make(chan struct{}, 16)
	for n := range names {
		mu.Lock()
		e := b.m[n]
		mu.Unlock()
		if d := now.Sub(e.at); d >= 0 && d < nameFresh {
			continue
		}
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer func() { <-slots; wg.Done() }()
			as, err := lookupName(ctx, n)
			if err == nil && len(as) > 0 {
				e.addrs = nil
				for _, a := range as {
					e.addrs = append(e.addrs, a.Unmap().WithZone(""))
				}
			}
			e.at = now
			mu.Lock()
			b.m[n] = e
			mu.Unlock()
		}()
	}
	wg.Wait()
	out := map[string][]netip.Addr{}
	for n, e := range b.m {
		out[n] = e.addrs
	}
	return out
}
