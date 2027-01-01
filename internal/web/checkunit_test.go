package web_test

import (
	"context"
	"testing"

	"github.com/max-zit/watchzit/internal/store"
)

// TestUnitFollowsTheCheck: the series take the unit of a check changed later.
func TestUnitFollowsTheCheck(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c, _ := e.setupAdmin("192.168.1.10")
	c.post("/devices/new", "name", "s", "address", "10.0.0.1")
	in := store.CheckInput{Type: store.CheckJSON, Name: "t", IntervalS: 60, Params: store.CheckParams{URL: "http://10.0.0.1/", Path: "a", Unit: "W"}}
	id, err := e.st.CreateCheck(ctx, 1, in)
	if err != nil {
		t.Fatal(err)
	}
	units := func() string {
		x, err := e.st.CheckByID(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		s := ""
		for _, m := range x.Series {
			s += m.Metric + "=" + m.Unit + " "
		}
		return s
	}
	for _, u := range []string{"kW", "", "W"} {
		in.Params.Unit = u
		if err := e.st.UpdateCheck(ctx, id, in); err != nil {
			t.Fatal(err)
		}
		if got := units(); got != "value="+u+" response_ms=ms " {
			t.Errorf("%q: %s", u, got)
		}
	}
}
