package poller

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/store"
)

// TestTopologyTimes: a MAC or ARP table that was not read keeps its rows and
// its old time, over SNMP and over the RouterOS API.
func TestTopologyTimes(t *testing.T) {
	ctx := context.Background()
	st, _, p, dev := snmpEnv(t)
	var broken atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/rest/ip/neighbor":
			_, _ = w.Write([]byte(`[]`))
		case broken.Load():
			http.Error(w, "busy", http.StatusInternalServerError)
		case r.URL.Path == "/rest/interface/bridge/host":
			_, _ = w.Write([]byte(`[{"mac-address":"02:00:00:00:00:99","on-interface":"ether1","bridge":"b"}]`))
		case r.URL.Path == "/rest/ip/arp":
			_, _ = w.Write([]byte(`[{"mac-address":"02:00:00:00:00:98","address":"10.0.0.98","interface":"ether1"}]`))
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	if _, err := st.CreateCheck(ctx, dev, store.CheckInput{Type: store.CheckRouterOS, Params: store.CheckParams{Port: port, User: "api", Secret: "x"}}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetInterfaces(ctx, dev, []store.Interface{{Index: 1, Name: "ether1", Type: 6}}); err != nil {
		t.Fatal(err)
	}
	t0 := time.Now().Truncate(time.Second)
	times := func() store.TopoTimes {
		t.Helper()
		m, err := st.TopoTableTimes(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return m[dev]
	}
	p.now = func() time.Time { return t0 }
	p.RouterTopology(ctx, dev)
	if x := times(); !x.FDB.Equal(t0) || !x.ARP.Equal(t0) || !x.Neighbours.IsZero() {
		t.Fatalf("first read: %+v", x)
	}
	// later the tables do not answer; SNMP has no MAC table of its own
	broken.Store(true)
	p.now = func() time.Time { return t0.Add(time.Hour) }
	if err := p.load(ctx); err != nil {
		t.Fatal(err)
	}
	p.RouterTopology(ctx, dev)
	p.Topology(ctx, dev)
	x := times()
	if !x.FDB.Equal(t0) || !x.Neighbours.Equal(t0.Add(time.Hour)) {
		t.Fatalf("the MAC table counts as fresh: %+v", x)
	}
	topo, _ := st.LoadTopology(ctx)
	if len(topo.FDB) != 1 {
		t.Fatalf("the old rows are gone: %+v", topo.FDB)
	}
	// a table that is not given keeps its time
	if err := st.SetTopology(ctx, dev, t0.Add(2*time.Hour), nil, nil, []store.TopoARP{{Address: netip.MustParseAddr("10.0.0.1"), MAC: "02:00:00:00:00:01"}}); err != nil {
		t.Fatal(err)
	}
	if y := times(); !y.ARP.Equal(t0.Add(2*time.Hour)) || !y.FDB.Equal(t0) || !y.Neighbours.Equal(x.Neighbours) {
		t.Fatalf("%+v", y)
	}
}
