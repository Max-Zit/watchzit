package alert

import (
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/store"
)

// TestDownWithoutResult: a device and a check that are down stay down, with
// one problem each, while there is no result (the collector is offline, a
// check is added, one is paused and unpaused) and end on a real "up".
func TestDownWithoutResult(t *testing.T) {
	v := newEval(t)
	dev := v.device("site")
	ping, ssh := v.check(dev, store.CheckICMP, "Ping"), v.check(dev, store.CheckTCP, "SSH")
	other := v.device("half")
	halfUp, halfDown := v.check(other, store.CheckICMP, "Ping"), v.check(other, store.CheckTCP, "SSH")
	v.result(store.StatusDown, nil, ping, ssh, halfDown)
	v.result(store.StatusUp, nil, halfUp)
	v.now = v.now.Add(time.Minute)
	const all = "half: Check down (SSH), site: Device down"
	v.want("down", all)
	v.told = nil

	v.result(store.StatusUnknown, nil, ping, ssh, halfUp, halfDown)
	v.want("collector offline", all)
	v.now = v.now.Add(time.Hour)
	v.want("an hour later", all)
	v.result(store.StatusDown, nil, ping, ssh, halfDown)
	v.result(store.StatusUp, nil, halfUp)
	v.want("collector back", all)

	added := v.check(dev, store.CheckTCP, "HTTPS")
	v.want("a check added", all)
	in := store.CheckInput{Name: "SSH", IntervalS: 60, Params: store.CheckParams{Port: 22}}
	in.Paused = true
	v.must(v.st.UpdateCheck(bg, ssh, in))
	v.want("a check paused", all)
	in.Paused = false
	v.must(v.st.UpdateCheck(bg, ssh, in))
	v.want("a check unpaused", all)
	v.wantTold("all the time")

	v.result(store.StatusDown, nil, ssh)
	v.result(store.StatusUp, nil, added, halfDown)
	v.now = v.now.Add(time.Second)
	v.must(v.e.Evaluate(bg))
	v.wantTold("a real up", "resolved site: Device down", "resolved half: Check down")
}

// TestClockSetBack: open problems of a device and a check that are down go
// on when the clock is set back, and the device-down problem still speaks
// for the device's checks.
func TestClockSetBack(t *testing.T) {
	v := newEval(t)
	changeKind := func(forS int) {
		t.Helper()
		v.exec(`UPDATE triggers SET for_s=$1 WHERE kind='device_down'`, forS)
	}
	changeKind(300) // waits longer than check-down
	dev, half := v.device("site"), v.device("half")
	ping, up, ssh := v.check(dev, store.CheckICMP, "Ping"), v.check(half, store.CheckICMP, "Ping"), v.check(half, store.CheckTCP, "SSH")
	v.result(store.StatusDown, nil, ping, ssh)
	v.result(store.StatusUp, nil, up)
	v.now = v.now.Add(5 * time.Minute)
	const all = "half: Check down (SSH), site: Device down"
	v.want("down", all)
	v.told = nil
	v.now = v.now.Add(-2 * time.Hour)
	v.want("clock set back", all)
	v.now = v.now.Add(2 * time.Hour)
	v.want("clock right again", all)
	v.wantTold("clock moved")
}

// TestDownCheckGone: a device does not stay down for a check that was
// deleted or paused when the others never had a result; another check that
// is down keeps it down; nothing is left when no check is.
func TestDownCheckGone(t *testing.T) {
	v := newEval(t)
	status := func(dev int64) string {
		t.Helper()
		d, err := v.st.DeviceByID(bg, dev)
		v.must(err)
		return d.Status
	}
	paused := store.CheckInput{Name: "x", IntervalS: 60, Paused: true}
	for _, c := range []struct {
		name string
		gone func(check int64)
	}{
		{"deleted", func(id int64) { _, err := v.st.DeleteCheck(bg, id); v.must(err) }},
		{"paused", func(id int64) { v.must(v.st.UpdateCheck(bg, id, paused)) }},
	} {
		dev := v.device(c.name)
		a, b := v.check(dev, store.CheckICMP, "A"), v.check(dev, store.CheckICMP, "B")
		v.result(store.StatusDown, nil, a, b)
		fresh := v.check(dev, store.CheckICMP, "never ran")
		v.now = v.now.Add(time.Minute)
		v.want(c.name, c.name+": Device down")
		c.gone(a)
		v.want(c.name+": one of two", c.name+": Device down")
		c.gone(b)
		if s := status(dev); s != store.StatusUnknown {
			t.Fatalf("%s: device %s without a check that is down", c.name, s)
		}
		v.want(c.name+": both", "")
		c.gone(fresh)
		if s := status(dev); s != store.StatusUnknown {
			t.Fatalf("%s: device %s without checks", c.name, s)
		}
	}
}
