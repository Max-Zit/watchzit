package web_test

import (
	"context"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/store"
)

// TestAgentSweep: an agent that went away while the console was off is
// marked offline some minutes after its start, not while agents are still
// connecting again, and not when it is paused or reported a moment ago.
func TestAgentSweep(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c, _ := e.setupAdmin("192.168.1.10")
	check := map[string]int64{}
	for i, n := range []string{"dead", "paused", "device off", "back"} {
		c.post("/devices/new", "name", n, "address", "10.0.0."+string(rune('1'+i)))
		in := store.CheckInput{Type: store.CheckAgent, Name: "Agent", IntervalS: 60, Paused: n == "paused"}
		id, err := e.st.CreateCheck(ctx, int64(i+1), in)
		if err != nil {
			t.Fatal(err)
		}
		check[n] = id
	}
	c.post("/devices/bulk", "action", "pause", "id", "3")
	up := func(n string, at time.Time) {
		t.Helper()
		if _, err := e.st.SaveResults(ctx, []store.CheckResult{{CheckID: check[n], At: at, Status: store.StatusUp, Text: "connected"}}); err != nil {
			t.Fatal(err)
		}
	}
	for n := range check {
		up(n, e.now.Add(-time.Hour)) // the console was off since
	}
	if _, err := e.st.Pool().Exec(ctx, `UPDATE devices SET agent_online=true, agent_seen=$1`, e.now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	status := func(n string) string {
		t.Helper()
		x, err := e.st.CheckByID(ctx, check[n])
		if err != nil {
			t.Fatal(err)
		}
		return x.Status
	}
	for range 5 {
		e.srv.SweepAgents(ctx)
		for n := range check {
			if s := status(n); s != store.StatusUp {
				t.Fatalf("%s is %s while agents connect again", n, s)
			}
		}
		e.now = e.now.Add(time.Minute)
	}
	up("back", e.now.Add(-time.Minute))
	e.srv.SweepAgents(ctx)
	for n, want := range map[string]string{"dead": store.StatusDown, "paused": store.StatusUp, "device off": store.StatusUp, "back": store.StatusUp} {
		if s := status(n); s != want {
			t.Errorf("%s is %s, want %s", n, s, want)
		}
	}
	d, _ := e.st.DeviceByID(ctx, 1)
	var online bool
	var seen time.Time
	if err := e.st.Pool().QueryRow(ctx, `SELECT agent_online, agent_seen FROM devices WHERE id=1`).Scan(&online, &seen); err != nil {
		t.Fatal(err)
	}
	if d.Status != store.StatusDown || online || e.now.Sub(seen) < time.Hour {
		t.Fatalf("device %s, online %v, seen %v", d.Status, online, seen)
	}
}
