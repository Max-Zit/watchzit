package auth

import (
	"sync"
	"testing"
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
