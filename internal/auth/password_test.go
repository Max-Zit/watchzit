package auth

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// TestHashSlots: hashes run a few at a time (64 MiB each), and a burst of
// them still finishes.
func TestHashSlots(t *testing.T) {
	if c := cap(hashSlots); c < 2 || c > 4 {
		t.Fatalf("hash slots %d", c)
	}
	h, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 3*cap(hashSlots); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, err := VerifyPassword(h, "correct horse battery"); !ok || err != nil {
				t.Errorf("verify: %v %v", ok, err)
			}
		}()
	}
	wg.Wait()
	if len(hashSlots) != 0 {
		t.Fatalf("slots left taken: %d", len(hashSlots))
	}
}

// TestSignInWaitsBriefly: a sign-in waits for a hash slot only a short
// while (and only while its request lives), then gives up with ErrBusy, so a
// burst cannot queue everyone else out; setting a password still waits.
func TestSignInWaitsBriefly(t *testing.T) {
	h, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	old := slotWait
	slotWait = 100 * time.Millisecond
	t.Cleanup(func() { slotWait = old })
	for i := 0; i < cap(hashSlots); i++ { // a burst holds every slot
		hashSlots <- struct{}{}
	}
	start := time.Now()
	if _, err := VerifyPasswordContext(context.Background(), h, "correct horse battery"); !errors.Is(err, ErrBusy) {
		t.Fatalf("verify with every slot taken: %v", err)
	}
	if err := BurnTime(context.Background(), "x"); !errors.Is(err, ErrBusy) {
		t.Fatalf("burn time with every slot taken: %v", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("waited %v", d)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	slotWait = time.Hour
	if _, err := VerifyPasswordContext(ctx, h, "correct horse battery"); !errors.Is(err, ErrBusy) {
		t.Fatalf("verify for an ended request: %v", err)
	}
	// the unbounded verification waits until a slot is free
	got := make(chan bool)
	go func() {
		ok, _ := VerifyPassword(h, "correct horse battery")
		got <- ok
	}()
	time.Sleep(50 * time.Millisecond)
	for i := 0; i < cap(hashSlots); i++ {
		<-hashSlots
	}
	if !<-got {
		t.Fatal("waiting verification failed")
	}
	// with a free slot the bounded one works
	if ok, err := VerifyPasswordContext(context.Background(), h, "correct horse battery"); !ok || err != nil {
		t.Fatalf("verify: %v %v", ok, err)
	}
}
