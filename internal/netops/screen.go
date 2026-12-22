package netops

import (
	"context"
	"errors"
	"sync"
	"time"
)

// Limits of what one session may print: a shell may show a configuration
// (as large as for a backup), a RouterOS command only a short answer.
const (
	maxShell  = 4 << 20
	maxAnswer = 256 << 10
)

// lookEvery is the shortest time between two looks at the output.
const lookEvery = 20 * time.Millisecond

var errTooMuch = errors.New("the device sends too much output")

// screen collects what a session prints and wakes up who waits for it. At
// its limit it calls stop once, which ends the session.
type screen struct {
	limit int
	stop  func()

	mu     sync.Mutex
	b      []byte
	last   time.Time
	closed bool
	full   bool
	change chan struct{}
}

func newScreen(limit int, stop func()) *screen {
	return &screen{limit: limit, stop: stop, change: make(chan struct{}, 1)}
}

func (s *screen) Write(p []byte) (int, error) {
	s.mu.Lock()
	room := s.limit - len(s.b)
	s.b = append(s.b, p[:min(len(p), room)]...)
	s.last = time.Now()
	over := len(p) > room && !s.full
	s.full = s.full || over
	s.mu.Unlock()
	s.wake()
	if over {
		go s.stop() // not under the locks of the SSH connection
	}
	return len(p), nil
}

func (s *screen) wake() {
	select {
	case s.change <- struct{}{}:
	default:
	}
}

// end marks that nothing more comes.
func (s *screen) end() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.wake()
}

func (s *screen) len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.b)
}

// since is the text after an offset.
func (s *screen) since(n int) string { return s.part(n, s.limit) }

// part is at most max bytes of the text after an offset.
func (s *screen) part(n, max int) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.b[min(n, len(s.b)):]
	return string(b[:min(max, len(b))])
}

func (s *screen) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func (s *screen) tooMuch() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.full
}

// wait calls ok after changes (at most every lookEvery) and when it became
// quiet, until it returns true. It reports false when the time is over, the
// session ended or printed too much, or ctx ended. Only one goroutine waits.
func (s *screen) wait(ctx context.Context, limit, quiet time.Duration, ok func(quiet bool) bool) bool {
	end := time.Now().Add(limit)
	for {
		s.mu.Lock()
		closed, full, still := s.closed, s.full, time.Since(s.last) >= quiet
		s.mu.Unlock()
		if full {
			return false
		}
		if ok(still || closed) {
			return true
		}
		if closed || time.Now().After(end) || !pause(ctx, min(lookEvery, quiet)) {
			return false
		}
		t := time.NewTimer(quiet)
		select {
		case <-s.change:
		case <-t.C:
		case <-ctx.Done():
		}
		t.Stop()
	}
}
