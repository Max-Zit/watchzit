package netops

import (
	"bytes"
	"context"
	"sync"
	"time"
)

// maxOutput limits what is kept of one session (as for a backup).
const maxOutput = 4 << 20

// screen collects what a session prints and wakes up who waits for it.
type screen struct {
	mu     sync.Mutex
	b      bytes.Buffer
	last   time.Time
	closed bool
	change chan struct{}
}

func newScreen() *screen { return &screen{change: make(chan struct{})} }

func (s *screen) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.b.Len() < maxOutput {
		s.b.Write(p)
	}
	s.last = time.Now()
	close(s.change)
	s.change = make(chan struct{})
	return len(p), nil
}

// end marks that nothing more comes.
func (s *screen) end() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	close(s.change)
	s.change = make(chan struct{})
}

func (s *screen) len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Len()
}

// since is the text after an offset.
func (s *screen) since(n int) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return string(s.b.Bytes()[min(n, s.b.Len()):])
}

// wait calls ok after every change (and when it became quiet) until it
// returns true. It reports false when the time is over, the session ended
// or ctx ended.
func (s *screen) wait(ctx context.Context, limit, quiet time.Duration, ok func(quiet bool) bool) bool {
	end := time.Now().Add(limit)
	for {
		s.mu.Lock()
		ch, closed, still := s.change, s.closed, time.Since(s.last) >= quiet
		s.mu.Unlock()
		if ok(still || closed) {
			return true
		}
		if closed || ctx.Err() != nil || time.Now().After(end) {
			return false
		}
		t := time.NewTimer(quiet)
		select {
		case <-ch:
		case <-t.C:
		case <-ctx.Done():
		}
		t.Stop()
	}
}

func (s *screen) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}
