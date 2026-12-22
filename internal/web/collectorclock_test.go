package web_test

import (
	"context"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/poller"
	"github.com/max-zit/watchzit/internal/proto"
	"github.com/max-zit/watchzit/internal/store"
)

// TestCollectorClock: results of a collector whose clock is off get their
// real times, new ones as well as those queued during an outage.
func TestCollectorClock(t *testing.T) {
	for _, x := range []struct {
		name  string
		off   time.Duration // of the collector's clock
		batch bool          // the batches carry its time (else only its agent reports)
		want  time.Duration // how far the stored times are off
	}{
		{"slow", -10 * time.Minute, true, 0},
		{"slow by days", -72 * time.Hour, true, 0},
		{"fast", 40 * time.Second, true, 0},
		{"fast by hours", 3 * time.Hour, true, 0},
		{"right", 0, true, 0},
		{"nearly right", -2 * time.Second, true, -2 * time.Second},
		{"older collector, slow", -10 * time.Minute, false, 0},
		{"older collector, right", 0, false, 0},
	} {
		t.Run(x.name, func(t *testing.T) {
			e := newEnv(t)
			ctx := context.Background()
			coll, err := e.st.CreateDevice(ctx, store.DeviceInput{Name: "probe", Address: "10.0.0.5"})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := e.st.Pool().Exec(ctx, `UPDATE devices SET agent_key='x', collector=true WHERE id=$1`, coll); err != nil {
				t.Fatal(err)
			}
			dev, err := e.st.CreateDevice(ctx, store.DeviceInput{Name: "nas", Address: "10.0.0.6"})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := e.st.SetDeviceCollector(ctx, []int64{dev}, coll); err != nil {
				t.Fatal(err)
			}
			check, err := e.st.CreateCheck(ctx, dev, store.CheckInput{Type: store.CheckTCP, Params: store.CheckParams{Port: 445}})
			if err != nil {
				t.Fatal(err)
			}
			// sent now, run the given time ago
			send := func(ages ...time.Duration) {
				t.Helper()
				clock := e.now.Add(x.off)
				rr := &poller.RemoteResults{}
				if x.batch {
					rr.Now = clock
				} else if err := e.srv.AgentReportForTest(ctx, coll, &proto.Report{Time: clock, MemTotal: 1 << 30}); err != nil {
					t.Fatal(err)
				}
				for _, a := range ages {
					rr.Results = append(rr.Results, poller.RemoteResult{Result: store.CheckResult{CheckID: check, At: clock.Add(-a), Status: store.StatusUp, Text: a.String()}})
				}
				if err := e.srv.CollectorResultsForTest(ctx, coll, rr); err != nil {
					t.Fatal(err)
				}
			}
			last := func(when string, age time.Duration) {
				t.Helper()
				c, err := e.st.CheckByID(ctx, check)
				if err != nil || c.LastRun == nil {
					t.Fatal(when, "nothing stored", err)
				}
				if got := c.LastRun.Sub(e.now.Add(-age)); (got-x.want).Abs() > time.Millisecond || c.LastText != age.String() {
					t.Fatalf("%s: off by %v, %q", when, got, c.LastText)
				}
			}
			send(4 * time.Second)
			last("first", 4*time.Second)
			e.now = e.now.Add(time.Minute)
			send(5 * time.Second)
			last("next", 5*time.Second)
			// the console marks the check while the collector is away, then the
			// queued results come
			e.now = e.now.Add(10 * time.Second)
			if _, err := e.st.SaveResults(ctx, []store.CheckResult{{CheckID: check, At: e.now, Status: store.StatusUnknown, Text: "offline"}}); err != nil {
				t.Fatal(err)
			}
			e.now = e.now.Add(2 * time.Hour)
			send(119*time.Minute, 90*time.Minute)
			last("queued", 90*time.Minute)
		})
	}
}
