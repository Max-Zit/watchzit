package poller

import (
	"context"
	"testing"

	"github.com/max-zit/watchzit/internal/store"
)

// TestHARoleStoredLater: a HA role the database did not take is stored by
// the next run, also when it is the first one of a device.
func TestHARoleStoredLater(t *testing.T) {
	st, _, p, _ := snmpEnv(t)
	ctx := context.Background()
	dev, err := st.CreateDevice(ctx, store.DeviceInput{Name: "fw", Address: "10.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	failed := func(state string) {
		t.Helper()
		gone, cancel := context.WithCancel(ctx)
		cancel()
		p.haState(gone, dev, state, "vrrp")
	}
	want := func(state string) {
		t.Helper()
		p.haState(ctx, dev, state, "vrrp")
		r, err := st.DeviceHA(ctx, dev)
		if err != nil {
			t.Fatal(err)
		}
		if got := r; state == "" && got != nil || state != "" && (got == nil || got.State != state) {
			t.Fatalf("role %+v, want %q", got, state)
		}
	}
	failed(store.HAMaster)
	want(store.HAMaster)
	failed(store.HABackup)
	want(store.HABackup)
	failed("")
	want("")
}
