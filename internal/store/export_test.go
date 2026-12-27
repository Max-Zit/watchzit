package store

import (
	"context"
	"net/netip"
	"time"
)

// SetLookupName replaces the resolver.
func SetLookupName(f func(ctx context.Context, name string) ([]netip.Addr, error)) (undo func()) {
	old := lookupName
	lookupName = f
	return func() { lookupName = old }
}

// AgeNames makes every known name due for a look-up.
func (s *Store) AgeNames() {
	s.names.mu.Lock()
	defer s.names.mu.Unlock()
	for n, e := range s.names.m {
		e.at = e.at.Add(-time.Hour)
		s.names.m[n] = e
	}
}
