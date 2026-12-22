package netops

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

// TestScreenLimit: output without an end stops the session at the limit and
// is not looked at after every piece.
func TestScreenLimit(t *testing.T) {
	var stopped atomic.Int32
	s := newScreen(100<<10, func() { stopped.Add(1) })
	done := make(chan struct{})
	go func() {
		defer close(done)
		p := make([]byte, 100)
		for range 1000 { // below the limit
			_, _ = s.Write(p)
			time.Sleep(100 * time.Microsecond)
		}
		for range 3000 {
			_, _ = s.Write(p)
		}
	}()
	looks := 0
	begin := time.Now()
	if s.wait(context.Background(), 10*time.Second, 50*time.Millisecond, func(bool) bool { looks++; return false }) {
		t.Fatal("found something")
	}
	took := time.Since(begin)
	<-done
	time.Sleep(20 * time.Millisecond)
	if !s.tooMuch() || s.len() != 100<<10 || stopped.Load() != 1 {
		t.Fatalf("full %v, %d bytes, stopped %d times", s.tooMuch(), s.len(), stopped.Load())
	}
	if most := int(took/lookEvery) + 3; looks > most {
		t.Fatalf("looked %d times in %v", looks, took)
	}
}
