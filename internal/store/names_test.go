package store_test

import (
	"context"
	"errors"
	"maps"
	"net/netip"
	"sync"
	"testing"

	"github.com/max-zit/watchzit/internal/store"
)

// TestSenderAddresses: what devices added by name send is recognised by
// the present address of the name; without a resolver the last one counts,
// and a device with that very address goes first.
func TestSenderAddresses(t *testing.T) {
	ctx := context.Background()
	st := open(t)
	ids := map[string]int64{}
	for name, addr := range map[string]string{"router": "10.0.0.1", "switch": "Switch.lan", "nas": "nas.lan"} {
		id, err := st.CreateDevice(ctx, store.DeviceInput{Name: name, Address: addr})
		if err != nil {
			t.Fatal(err)
		}
		ids[name] = id
	}
	var mu sync.Mutex
	dns := map[string][]string{"switch.lan": {"::ffff:10.0.0.2", "fd00::2"}, "nas.lan": {"10.0.0.1"}}
	defer store.SetLookupName(func(_ context.Context, name string) (out []netip.Addr, err error) {
		mu.Lock()
		defer mu.Unlock()
		if dns[name] == nil {
			return nil, errors.New("no answer")
		}
		for _, a := range dns[name] {
			out = append(out, netip.MustParseAddr(a))
		}
		return out, nil
	})()
	want := func(when string, m map[string]string) {
		t.Helper()
		got, err := st.SenderAddresses(ctx)
		if err != nil {
			t.Fatal(err)
		}
		exp := map[netip.Addr]int64{}
		for a, n := range m {
			exp[netip.MustParseAddr(a)] = ids[n]
		}
		if !maps.Equal(got, exp) {
			t.Fatalf("%s: %v, want %v", when, got, exp)
		}
		st.AgeNames()
	}
	want("first", map[string]string{"10.0.0.1": "router", "10.0.0.2": "switch", "fd00::2": "switch"})
	mu.Lock()
	dns["switch.lan"] = nil
	mu.Unlock()
	want("no resolver", map[string]string{"10.0.0.1": "router", "10.0.0.2": "switch", "fd00::2": "switch"})
	mu.Lock()
	dns["switch.lan"] = []string{"10.0.0.7"}
	mu.Unlock()
	want("moved", map[string]string{"10.0.0.1": "router", "10.0.0.7": "switch"})
}
