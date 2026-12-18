package web

import "sync"

// maxPasswordChecksPerIP bounds the password checks one address has in
// flight: each costs 64 MiB and a hash slot, and one client must not hold
// all the slots so that nobody else (the administrator) can sign in.
const maxPasswordChecksPerIP = 2

// inflight counts what each address has running.
type inflight struct {
	mu  sync.Mutex
	n   map[string]int
	max int
}

// passwordChecks is process-wide, like the hash slots it protects.
var passwordChecks = &inflight{n: map[string]int{}, max: maxPasswordChecksPerIP}

// take reserves a place for ip; false when it already has max running.
func (f *inflight) take(ip string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.n[ip] >= f.max {
		return false
	}
	f.n[ip]++
	return true
}

// done gives the place back.
func (f *inflight) done(ip string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.n[ip] <= 1 {
		delete(f.n, ip)
		return
	}
	f.n[ip]--
}
