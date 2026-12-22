package web_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/proto"
	"github.com/max-zit/watchzit/internal/store"
)

// TestAgentNetByName: the interface checks of an agent follow their
// interfaces by name when the system numbers them anew; one that was
// renamed keeps its check by its index.
func TestAgentNetByName(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	dev, err := e.st.CreateDevice(ctx, store.DeviceInput{Name: "srv", Address: "10.0.0.5"})
	if err != nil {
		t.Fatal(err)
	}
	report := func(nets ...proto.Net) map[string]*store.Check { // by the check's name
		t.Helper()
		e.now = e.now.Add(time.Minute)
		for i := range nets {
			nets[i].MAC, nets[i].Up = fmt.Sprintf("52:54:00:00:00:%02x", i), true
			nets[i].OutBps = f64(0)
		}
		if err := e.srv.AgentReportForTest(ctx, dev, &proto.Report{MemTotal: 1 << 30, Nets: nets}); err != nil {
			t.Fatal(err)
		}
		cs, err := e.st.DeviceChecks(ctx, dev)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]*store.Check{}
		for _, c := range cs {
			if c.Type == store.CheckAgentNet {
				if out[c.Name] != nil {
					t.Fatalf("two checks for %s", c.Name)
				}
				out[c.Name] = c
			}
		}
		return out
	}
	net := func(index int, name string, in float64) proto.Net {
		return proto.Net{Index: index, Name: name, InBps: &in}
	}
	check := func(when string, c *store.Check, index int, text string) {
		t.Helper()
		if c == nil || c.Params.IfIndex != index || c.LastText != text {
			t.Fatalf("%s: %+v", when, c)
		}
	}
	report(net(2, "eth0", 1000), net(3, "eth1", 2000))
	// a new card came first: all have other numbers
	m := report(net(2, "eth2", 5000), net(3, "eth0", 1000), net(4, "eth1", 2000))
	if len(m) != 3 {
		t.Fatalf("%d checks", len(m))
	}
	check("eth0", m["eth0"], 3, "up · ↓ 1 kbit/s  ↑ 0 bit/s")
	check("eth1", m["eth1"], 4, "up · ↓ 2 kbit/s  ↑ 0 bit/s")
	check("eth2", m["eth2"], 2, "up · ↓ 5 kbit/s  ↑ 0 bit/s")
	// eth1 is called lan now
	m = report(net(2, "eth2", 5000), net(3, "eth0", 1000), net(4, "lan", 7000))
	if len(m) != 3 {
		t.Fatalf("%d checks after a new name", len(m))
	}
	check("renamed", m["eth1"], 4, "up · ↓ 7 kbit/s  ↑ 0 bit/s")
}
