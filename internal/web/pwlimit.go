package web

import (
	"net/netip"
	"sync"

	"github.com/max-zit/watchzit/internal/auth"
)

// maxPasswordChecksPerIP bounds the password checks one client has in
// flight: each costs 64 MiB and a hash slot, and one client must not hold
// all the slots so that nobody else (the administrator) can sign in.
const maxPasswordChecksPerIP = 2

// perClientChecks is the bound for this server: at most
// maxPasswordChecksPerIP, and always at least one slot fewer than there are
// hash slots, so one client never holds them all.
func perClientChecks() int {
	return min(maxPasswordChecksPerIP, max(1, auth.HashSlots()-1))
}

// inflight counts what each client has running.
type inflight struct {
	mu  sync.Mutex
	n   map[string]int
	max int
}

// passwordChecks is process-wide, like the hash slots it protects.
var passwordChecks = &inflight{n: map[string]int{}, max: perClientChecks()}

// clientKey is what the limit counts by: an IPv4 address, or the /64 of an
// IPv6 address (one client usually has a whole /64 to pick addresses from).
func clientKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	a = a.Unmap()
	if a.Is6() {
		p, _ := a.WithZone("").Prefix(64)
		return p.String()
	}
	return a.String()
}

// take reserves a place for ip's client; false when it already has max
// running.
func (f *inflight) take(ip string) bool {
	k := clientKey(ip)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.n[k] >= f.max {
		return false
	}
	f.n[k]++
	return true
}

// done gives the place back.
func (f *inflight) done(ip string) {
	k := clientKey(ip)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.n[k] <= 1 {
		delete(f.n, k)
		return
	}
	f.n[k]--
}
