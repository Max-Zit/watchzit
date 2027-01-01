package checks

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/store"
)

// rawRouter answers each path of the REST API with a text as it stands.
func rawRouter(t *testing.T, paths map[string]string) (store.CheckParams, Target) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, ok := paths[strings.TrimPrefix(r.URL.Path, "/rest/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, s)
	}))
	t.Cleanup(srv.Close)
	return store.CheckParams{Port: portOf(t, srv.URL), User: "monitor"}, Target{Host: "127.0.0.1", Secret: "x"}
}

// TestRouterTablesBounded: how much a router sends does not decide how much
// memory and time it takes.
func TestRouterTablesBounded(t *testing.T) {
	ctx := context.Background()
	empty := "[" + strings.Repeat("{},", 5<<20) + "{}]"
	p, tg := rawRouter(t, map[string]string{"ip/neighbor": empty, "interface/bridge/host": empty, "ip/arp": "[" + strings.Repeat(`{"mac-address":"00:00:00:00:00:01"},`, 60000) + "{}]",
		"interface/bridge/vlan": `[{"bridge":"b","vlan-ids":"1-4094","current-tagged":"` + strings.Repeat(",", 8<<20) + `ether1","disabled":"false"}]`})
	var a, b runtime.MemStats
	runtime.ReadMemStats(&a)
	rt, err := RouterOSTopology(ctx, p, tg)
	runtime.ReadMemStats(&b)
	if err != nil || len(rt.Neighbours) != maxRouterRows || len(rt.Hosts) != maxRouterRows || len(rt.ARP) != maxRouterRows {
		t.Fatalf("%v", err)
	}
	if n := (b.TotalAlloc - a.TotalAlloc) >> 20; n > 250 {
		t.Errorf("%d MB for tables of empty rows", n)
	}
	start := time.Now()
	vs, err := RouterOSVLANs(ctx, p, tg)
	if err != nil || len(vs) != 4094 || vs[0].Port != "ether1" || time.Since(start) > 10*time.Second {
		t.Errorf("%d VLANs in %v, %v", len(vs), time.Since(start), err)
	}
	// clients of very many access points: ends with the time of the check
	var caps, regs strings.Builder
	for i := range maxRouterRows {
		fmt.Fprintf(&caps, `{"identity":"cap%d-%s"},`, i, strings.Repeat("x", 100))
		fmt.Fprintf(&regs, `{"interface":"if%d-%s"},`, i, strings.Repeat("x", 100))
	}
	p, tg = rawRouter(t, map[string]string{"caps-man/remote-cap": "[" + caps.String() + "{}]", "caps-man/registration-table": "[" + regs.String() + "{}]"})
	p.Vendor = "capsman"
	short, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	start = time.Now()
	if _, err := WirelessAPI(short, p, tg); err == nil || time.Since(start) > 5*time.Second {
		t.Errorf("access points: %v after %v", err, time.Since(start))
	}
}

// TestRouterBigAndOdd: a router of a big network is read whole; values of
// other kinds and unknown fields do no harm, a broken answer is an error.
func TestRouterBigAndOdd(t *testing.T) {
	var hosts strings.Builder
	const n = 30000
	for i := range n {
		fmt.Fprintf(&hosts, `{".id":"*%X","age":"10s","bridge":"bridge1","dynamic":"true","external":"false","interface":"ether%d","invalid":"false","local":"false","mac-address":"02:00:00:%02X:%02X:%02X","on-interface":"ether%d","vid":"%d"},`+"\n",
			i, i%48+1, i>>16, i>>8&255, i&255, i%48+1, i%4000+1)
	}
	list := strings.TrimSuffix(hosts.String(), ",\n")
	p, tg := rawRouter(t, map[string]string{"ip/neighbor": `null`, "interface/bridge/host": "[" + list + "]",
		"ip/arp":                `[{"address":"10.0.0.2","mac-address":"02:00:00:00:00:02","interface":"bridge1","x":{"mac-address":[1,{"a":2}]}},{"address":"10.0.0.3"`,
		"interface/bridge/vlan": `[{"vlan-ids":10,"current-tagged":"ether1","disabled":"false","extra":[[]]}]`, "interface/vlan": `[{"vlan-id":10,"name":"mgmt"}]`,
		"interface/vrrp": `{"error":1}`, "interface/vxlan": `[1]`})
	rt, err := RouterOSTopology(context.Background(), p, tg)
	if err != nil || len(rt.Hosts) != n || rt.Hosts[n-1] != (RouterHost{Port: "ether48", MAC: "02:00:00:00:75:2F", VLAN: 2000}) {
		t.Fatalf("%d hosts, %v, last %+v", len(rt.Hosts), err, rt.Hosts[len(rt.Hosts)-1])
	}
	if rt.ARP != nil {
		t.Error("an answer that broke off counts as read")
	}
	if vs, err := RouterOSVLANs(context.Background(), p, tg); err != nil || fmt.Sprint(vs) != "[{10 mgmt ether1 true}]" {
		t.Errorf("VLANs: %v %v", vs, err)
	}
	if _, err := RouterOSVRRP(context.Background(), p, tg); err == nil {
		t.Error("an object was taken for a table")
	}
	if _, err := RouterOSVXLANs(context.Background(), p, tg); err == nil {
		t.Error("a number was taken for a row")
	}
}
