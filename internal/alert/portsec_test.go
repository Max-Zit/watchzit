package alert

import (
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/store"
)

// TestPortShutDown: the trigger for ports shut down by port security fires
// although such a check is down then; an unreachable switch opens nothing
// and keeps what is open; a port switched on again resolves it.
func TestPortShutDown(t *testing.T) {
	counts := func(shut float64) map[string]float64 {
		return map[string]float64{"ports_shutdown": shut, "new_violations": 0, "secure_ports": 4}
	}
	none := map[string]float64{} // what a run that could not read stores
	for _, typ := range []string{store.CheckSNMPPortSec, store.CheckPortSec} {
		v := newEval(t)
		v.exec(`DELETE FROM triggers WHERE kind <> 'metric'`)
		in := store.CheckInput{Type: typ, Name: "Port security", IntervalS: 60}
		if typ == store.CheckPortSec {
			in.Params = store.CheckParams{Vendor: "aoscx", User: "watch", Secret: "x"}
		}
		c, err := v.st.CreateCheck(bg, v.device("sw"), in)
		v.must(err)
		const open = "sw: Port shut down by port security (Port security)"
		step := func(when, status string, vals map[string]float64, want string) {
			t.Helper()
			v.now = v.now.Add(time.Minute)
			v.result(status, vals, c)
			v.want(typ+", "+when, want)
		}
		step("fine", store.StatusUp, counts(0), "")
		step("unreachable", store.StatusDown, none, "")
		step("a port shut", store.StatusDown, counts(1), open)
		step("unreachable with it", store.StatusDown, none, open)
		step("offline", store.StatusUnknown, nil, open)
		step("switched on", store.StatusUp, counts(0), "")
	}
}
