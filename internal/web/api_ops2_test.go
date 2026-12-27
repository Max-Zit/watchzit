package web_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/cfgbackup"
	"github.com/max-zit/watchzit/internal/helper"
	"github.com/max-zit/watchzit/internal/netops"
	"github.com/max-zit/watchzit/internal/netops/netopstest"
	"github.com/max-zit/watchzit/internal/store"
	"github.com/max-zit/watchzit/internal/web"
)

// guardEnv is an opsEnv whose guard is asked directly.
type guardEnv struct {
	*opsEnv
	t    *testing.T
	base string
}

func newGuardEnv(t *testing.T) *guardEnv {
	d := netopstest.NewRouterOS(t)
	g := &guardEnv{newOpsEnv(t, "mikrotik", &d.Server, fivePorts), t, d.Exported()}
	g.conf("")
	return g
}

// conf stores the usual configuration with more lines; all gives the whole.
func (g *guardEnv) conf(more string) { g.t.Helper(); g.all(g.base + more) }

func (g *guardEnv) all(text string) {
	g.t.Helper()
	if _, err := g.st.AddConfigVersion(context.Background(), store.ConfigVersion{DeviceID: g.dev, At: g.now, Hash: cfgbackup.Hash(text), Content: text}, 0); err != nil {
		g.t.Fatal(err)
	}
}

// ask is the last check before the change; the device sees WatchZit come
// from "from" and has these default gateways. code "" = it may go off.
func (g *guardEnv) ask(name, port, from string, gateways []string, code, text string) {
	g.t.Helper()
	seen := &netops.Seen{From: []netip.Addr{netip.MustParseAddr(from)}}
	for _, x := range gateways {
		seen.Gateways = append(seen.Gateways, netip.MustParseAddr(x))
	}
	err := g.srv.PortMayGoOffSeen(context.Background(), g.dev, port, seen)
	got := ""
	if err != nil {
		got = web.RefusalCode(err)
	}
	if got != code || err != nil && !strings.Contains(err.Error(), text) {
		g.t.Errorf("%s: %q %v, want %q with %q", name, got, err, code, text)
	}
}

const me = "10.0.0.250"

func (g *guardEnv) device(name, addr, kind string) int64 {
	g.t.Helper()
	id, err := g.st.CreateDevice(context.Background(), store.DeviceInput{Name: name, Address: addr, Kind: kind})
	if err != nil {
		g.t.Fatal(err)
	}
	return id
}

func (g *guardEnv) arp(dev int64, addr, mac string, ifx int) {
	g.t.Helper()
	if _, err := g.st.Pool().Exec(context.Background(), `INSERT INTO topo_arp(device_id, address, mac, if_index) VALUES($1,$2,$3,$4) ON CONFLICT (device_id, address) DO UPDATE SET mac=$3, if_index=$4`, dev, addr, mac, ifx); err != nil {
		g.t.Fatal(err)
	}
}

// What is seen on a VLAN interface of the port is on the port.
func TestOpsGuardVLANs(t *testing.T) {
	g := newGuardEnv(t)
	ctx := context.Background()
	var ifs []store.Interface
	for i, p := range fivePorts {
		ifs = append(ifs, store.Interface{Index: i + 1, Name: p, Type: 6, OperUp: true})
	}
	ifs = append(ifs, store.Interface{Index: 90, Name: "bridge1", Type: 209}, store.Interface{Index: 20, Name: "v10", Type: 135}, store.Interface{Index: 21, Name: "v10-20", Type: 135})
	if err := g.st.SetInterfaces(ctx, g.dev, ifs); err != nil {
		t.Fatal(err)
	}
	g.conf("/interface vlan add interface=ether5 name=v10 vlan-id=10\n/interface vlan add interface=v10 name=v10-20 vlan-id=20\n")
	g.ask("nothing on the VLANs", "ether5", me, nil, "", "")

	g.arp(g.dev, "10.0.0.77", "02:00:00:00:00:77", 90)
	g.topoKeepARP(store.TopoFDB{IfIndex: 21, MAC: "02:00:00:00:00:77"})
	g.ask("own path on the VLAN in the VLAN", "ether5", "10.0.0.77", nil, "port_own_path", "")

	printer := g.device("printer", "10.0.0.33", "printer")
	_ = g.st.SetInterfaces(ctx, printer, []store.Interface{{Index: 1, Name: "eth0", MAC: macPrinter, Type: 6}})
	g.topoKeepARP(store.TopoFDB{IfIndex: 20, MAC: macPrinter})
	g.ask("a monitored device on the VLAN", "ether5", me, nil, "port_link", "printer")

	g.topo(t, []store.TopoNeighbour{{IfIndex: 20, LocalPort: "v10", Name: "sw", Via: "LLDP"}}, store.TopoFDB{IfIndex: 3, MAC: macPrinter})
	g.ask("a neighbour on the VLAN", "ether5", me, nil, "port_link", "sw")
	g.topo(t, []store.TopoNeighbour{{LocalPort: "v10", Name: "sw", Via: "MikroTik"}}, store.TopoFDB{IfIndex: 3, MAC: macPrinter})
	g.ask("a neighbour on the VLAN by name", "ether5", me, nil, "port_link", "sw")
	g.topo(t, nil, store.TopoFDB{IfIndex: 3, MAC: macPrinter})

	_ = g.st.SetSTP(ctx, g.dev, []store.STPTree{{RootPort: 20}})
	g.ask("root port", "ether5", me, nil, "port_uplink", "root bridge")
	_ = g.st.SetSTP(ctx, g.dev, nil)

	mid, err := g.st.CreateMap(ctx, "m", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.st.SaveMapLayout(ctx, mid, &store.MapLayout{Nodes: []store.MapNode{{ID: -1, Kind: store.NodeDevice, DeviceID: g.dev}, {ID: -2, Kind: store.NodeDevice, DeviceID: printer, X: 300}},
		Links: []store.MapLink{{ID: -3, A: -1, B: -2, AIf: 21, Kind: "copper"}}}); err != nil {
		t.Fatal(err)
	}
	g.ask("a map link on the VLAN", "ether5", me, nil, "port_link", "printer")
}

// topoKeepARP replaces the MAC table and leaves the ARP table.
func (g *guardEnv) topoKeepARP(fdb ...store.TopoFDB) {
	g.t.Helper()
	fdb = append(fdb, store.TopoFDB{IfIndex: 1, MAC: macMe}, store.TopoFDB{IfIndex: 2, MAC: macGW}, store.TopoFDB{IfIndex: 5, MAC: macPC})
	if err := g.st.SetTopology(context.Background(), g.dev, g.now, []store.TopoNeighbour{}, fdb, nil); err != nil {
		g.t.Fatal(err)
	}
}

// A subinterface of a Cisco port belongs to the port.
func TestOpsGuardSubinterface(t *testing.T) {
	d := netopstest.NewIOS(t)
	g := &guardEnv{newOpsEnv(t, "cisco", &d.Server, []string{"GigabitEthernet0/1", "GigabitEthernet0/2", "GigabitEthernet0/3", "GigabitEthernet0/4", "GigabitEthernet0/5"}), t, ""}
	ctx := context.Background()
	ifs, _ := g.st.Interfaces(ctx, g.dev)
	ifs = append(ifs, store.Interface{Index: 20, Name: "Gi0/5.10", Descr: "GigabitEthernet0/5.10", Type: 135})
	if err := g.st.SetInterfaces(ctx, g.dev, ifs); err != nil {
		t.Fatal(err)
	}
	g.all("version 15.0\nhostname SW1\ninterface GigabitEthernet0/5\ninterface Vlan1\n ip address 10.0.0.2 255.255.255.0\nip default-gateway 10.0.0.254\nend\n")
	g.ask("plain", "GigabitEthernet0/5", me, nil, "", "")
	printer := g.device("printer", "10.0.0.33", "printer")
	_ = g.st.SetInterfaces(ctx, printer, []store.Interface{{Index: 1, Name: "eth0", MAC: macPrinter, Type: 6}})
	g.topo(t, nil, store.TopoFDB{IfIndex: 20, MAC: macPrinter})
	g.ask("a monitored device on the subinterface", "GigabitEthernet0/5", me, nil, "port_link", "printer")
}

// A monitored device that is seen nowhere may be the unknown one on the port.
func TestOpsGuardUnplaced(t *testing.T) {
	g := newGuardEnv(t)
	ctx := context.Background()
	g.ask("a plain PC", "ether5", me, nil, "", "")
	srv := g.device("srv", "10.0.0.60", "server")
	const mac = "02:00:00:00:00:60"
	g.ask("a server seen nowhere", "ether5", me, nil, "link_unknown", "srv")
	g.refused(t, "already when the request comes", disable("ether5"), 409, "link_unknown")

	// its MAC is known from this server's ARP table
	g.topo(t, nil, store.TopoFDB{IfIndex: 3, MAC: mac})
	g.ask("its MAC is not known", "ether5", me, nil, "link_unknown", "srv")
	undo := web.SetHosts(nil, map[netip.Addr]string{netip.MustParseAddr("10.0.0.60"): mac})
	g.ask("behind ether3", "ether5", me, nil, "", "")
	g.topo(t, nil, store.TopoFDB{IfIndex: 5, MAC: mac})
	g.ask("on the port", "ether5", me, nil, "port_link", "srv")
	undo()

	// or from the ARP table of another device, when that is not old
	g.topo(t, nil, store.TopoFDB{IfIndex: 3, MAC: mac}, store.TopoFDB{IfIndex: 3, MAC: macPrinter})
	other := g.device("router2", "10.0.0.33", "router")
	_ = g.st.SetInterfaces(ctx, other, []store.Interface{{Index: 1, Name: "eth0", MAC: macPrinter, Type: 6}})
	arp := []store.TopoARP{{Address: netip.MustParseAddr("10.0.0.60"), MAC: mac, IfIndex: 1}}
	_ = g.st.SetTopology(ctx, other, g.now.Add(-2*time.Hour), nil, nil, arp)
	g.ask("an old ARP table places nothing", "ether5", me, nil, "link_unknown", "srv")
	_ = g.st.SetTopology(ctx, other, g.now, nil, nil, arp)
	g.ask("behind ether3 (ARP of router2)", "ether5", me, nil, "", "")
	if _, err := g.st.DeleteDevice(ctx, srv); err != nil {
		t.Fatal(err)
	}

	// elsewhere, or the device or this server under another name
	g.device("branch", "172.16.5.5", "server")
	g.device("edge-web", "127.0.0.1", "server")
	g.device("edge-lan", "10.0.0.1", "router")
	g.device("watchzit", me, "server")
	g.ask("devices that need no place", "ether5", me, nil, "", "")

	// host names
	names := map[string]string{"nas.lan": "10.0.0.61", "far.lan": "172.16.9.9"}
	var waits atomic.Bool
	t.Cleanup(web.SetHosts(func(ctx context.Context, h string) (netip.Addr, error) {
		if a, err := netip.ParseAddr(h); err == nil {
			return a, nil
		}
		if waits.Load() {
			<-ctx.Done()
		}
		if a := names[h]; a != "" {
			return netip.ParseAddr(a)
		}
		return netip.Addr{}, errors.New("no such host")
	}, nil))
	g.device("far", "far.lan", "server")
	g.ask("a name in another network", "ether5", me, nil, "", "")
	nas := g.device("nas", "nas.lan", "server")
	g.ask("a name in this network, seen nowhere", "ether5", me, nil, "link_unknown", "nas")
	_, _ = g.st.DeleteDevice(ctx, nas)
	gone := g.device("gone", "gone.lan", "server")
	g.ask("a name that does not resolve", "ether5", me, nil, "link_unknown", "gone")
	_, _ = g.st.DeleteDevice(ctx, gone)
	for i := range 40 {
		g.device("slow"+strconv.Itoa(i), "slow"+strconv.Itoa(i)+".lan", "server")
	}
	waits.Store(true)
	begin := time.Now()
	g.ask("names that take long", "ether5", me, nil, "link_unknown", "")
	if d := time.Since(begin); d > web.OpsResolve+3*time.Second {
		t.Errorf("resolving took %v", d)
	}
}

func TestParseARP(t *testing.T) {
	m := web.ParseARP("IP address       HW type     Flags       HW address            Mask     Device\n10.0.0.1         0x1         0x2         02:00:00:00:00:01     *        eth0\n10.0.0.2         0x1         0x0         00:00:00:00:00:00     *        eth0\n")
	if len(m) != 1 || m[netip.MustParseAddr("10.0.0.1")] != "02:00:00:00:00:01" {
		t.Fatalf("%v", m)
	}
}

// Each table counts with its own time, and the RouterOS API is asked again
// before a port goes off.
func TestOpsTableTimes(t *testing.T) {
	d := netopstest.NewRouterOS(t)
	e := newOpsEnv(t, "mikrotik", &d.Server, fivePorts)
	ctx := context.Background()
	later := func(nb []store.TopoNeighbour, fdb []store.TopoFDB, arp []store.TopoARP) {
		t.Helper()
		e.topo(t, nil)
		e.now = e.now.Add(50 * time.Minute)
		if err := e.st.SetTopology(ctx, e.dev, e.now, nb, fdb, arp); err != nil {
			t.Fatal(err)
		}
	}
	later([]store.TopoNeighbour{}, nil, []store.TopoARP{})
	e.refused(t, "old MAC table", disable("ether5"), 409, "topology_old")
	later([]store.TopoNeighbour{}, []store.TopoFDB{}, nil)
	e.refused(t, "old ARP table", disable("ether5"), 409, "topology_old")

	// the printer moved to ether5 since the last read
	e.topo(t, nil, store.TopoFDB{IfIndex: 3, MAC: macPrinter})
	ifs, _ := e.st.Interfaces(ctx, e.dev)
	_ = e.st.SetInterfaces(ctx, e.dev, ifs)
	printer, _ := e.st.CreateDevice(ctx, store.DeviceInput{Name: "printer", Address: "10.0.0.33", Kind: "printer"})
	_ = e.st.SetInterfaces(ctx, printer, []store.Interface{{Index: 1, Name: "eth0", MAC: macPrinter, Type: 6}})
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rest/ip/neighbor", "/rest/ip/arp":
			_, _ = w.Write([]byte(`[]`))
		case "/rest/interface/bridge/host":
			_, _ = w.Write([]byte(`[{"mac-address":"` + macPrinter + `","on-interface":"ether5"},{"mac-address":"` + macMe + `","on-interface":"ether1"}]`))
		}
	}))
	defer api.Close()
	u, _ := url.Parse(api.URL)
	port, _ := strconv.Atoi(u.Port())
	if _, err := e.st.CreateCheck(ctx, e.dev, store.CheckInput{Type: store.CheckRouterOS, Params: store.CheckParams{Port: port, User: "api", Secret: "x"}}); err != nil {
		t.Fatal(err)
	}
	if a := e.run(t, disable("ether5")); a.Status != "failed" || !strings.Contains(a.Result, "leads to printer") && !strings.Contains(a.Result, "link to printer") || d.Off("ether5") {
		t.Fatalf("%+v", a)
	}
}

// Routes over an interface and routes learnt from others.
func TestOpsGuardRoutes(t *testing.T) {
	g := newGuardEnv(t)
	const far = "192.168.7.7"
	g.ask("the default route", "ether5", far, nil, "", "")
	g.conf("/ip route add dst-address=192.168.7.0/24 gateway=ether5\n")
	g.ask("a route over the port", "ether5", far, nil, "port_uplink", "")
	g.ask("another port", "ether4", far, nil, "port_unseen", "")
	g.conf("/interface vlan add interface=ether3 name=v3 vlan-id=3\n/ip route add dst-address=192.168.7.0/24 gateway=ether3\n")
	g.ask("a route over ether3", "ether5", far, nil, "", "")
	g.conf("/ip route add dst-address=192.168.7.0/24 gateway=l2tp-out1\n")
	g.ask("a route over a tunnel", "ether5", far, nil, "path_unknown", far)
	g.conf("/ip route add dst-address=192.168.7.0/24 gateway=bridge1\n")
	g.ask("a route over a bridge", "ether5", far, nil, "path_unknown", far)
	g.conf("/ip route add dst-address=192.168.7.0/24 gateway=10.0.0.9\n")
	g.ask("a gateway that is not seen", "ether5", far, nil, "path_unknown", far)
	g.conf("/routing ospf interface-template add area=backbone networks=10.0.0.0/24\n")
	g.ask("OSPF, not on a network of the device", "ether5", far, nil, "path_unknown", far)
	g.ask("OSPF, on a network of the device", "ether5", me, nil, "", "")
	// no static default route: the one the device has now (DHCP)
	g.all("/interface bridge add name=bridge1\n/ip address add address=10.0.0.1/24 interface=bridge1\n")
	g.ask("no route known", "ether5", far, nil, "path_unknown", far)
	g.ask("the gateway the device tells", "ether5", far, []string{"10.0.0.254"}, "", "")
	g.ask("the gateway the device tells is on the port", "ether2", far, []string{"10.0.0.254"}, "port_uplink", "gateway")
}

// The way out on the bridge the port is in.
func TestOpsGuardBridgeUplink(t *testing.T) {
	g := newGuardEnv(t)
	ports := "/interface bridge port add bridge=bridge1 interface=ether5\n/interface bridge port add bridge=bridge1 interface=ether1\n"
	for name, more := range map[string]string{
		"DHCP client":  "/ip dhcp-client add interface=bridge1\n",
		"WAN list":     "/interface list member add interface=bridge1 list=WAN\n",
		"PPPoE client": "/interface pppoe-client add interface=bridge1 name=pppoe-out1\n",
	} {
		// the usual static gateway is behind ether2 and would settle it
		g.all("/interface bridge add name=bridge1\n/ip address add address=10.0.0.1/24 interface=bridge1\n" + ports + more)
		g.ask(name+", gateway not known", "ether5", me, nil, "port_uplink", "bridge1")
		g.ask(name+", gateway not seen", "ether5", me, []string{"10.0.0.9"}, "port_uplink", "bridge1")
		g.ask(name+", gateway behind ether2", "ether5", me, []string{"10.0.0.254"}, "", "")
	}
	g.all("/interface bridge add name=bridge1\n/ip address add address=10.0.0.1/24 interface=bridge1\n" + ports)
	g.ask("no uplink on the bridge", "ether5", me, nil, "", "")
}

// A router with routed ports whose ARP table is empty (after a restart).
func TestOpsGuardRouted(t *testing.T) {
	g := newGuardEnv(t)
	ctx := context.Background()
	var ifs []store.Interface
	for i, p := range fivePorts {
		ifs = append(ifs, store.Interface{Index: i + 1, Name: p, Type: 6, OperUp: p == "ether1"})
	}
	ifs = append(ifs, store.Interface{Index: 90, Name: "bridge1", Type: 209})
	_ = g.st.SetInterfaces(ctx, g.dev, ifs)
	if err := g.st.SetTopology(ctx, g.dev, g.now, []store.TopoNeighbour{}, []store.TopoFDB{}, []store.TopoARP{}); err != nil {
		t.Fatal(err)
	}
	const mgmt = "/ip address add address=192.168.101.193/24 interface=ether1\n/ip route add gateway=192.168.101.254\n"
	gw := g.device("gw", "192.168.101.254", "router")
	mid, _ := g.st.CreateMap(ctx, "m", "admin")
	if _, err := g.st.SaveMapLayout(ctx, mid, &store.MapLayout{Nodes: []store.MapNode{{ID: -1, Kind: store.NodeDevice, DeviceID: g.dev}, {ID: -2, Kind: store.NodeDevice, DeviceID: gw, X: 300}},
		Links: []store.MapLink{{ID: -3, A: -1, B: -2, Kind: "copper"}}}); err != nil {
		t.Fatal(err)
	}
	g.all(mgmt)
	g.ask("a free port", "ether4", "192.168.101.104", nil, "", "")
	g.ask("the port of the network", "ether1", "192.168.101.104", nil, "port_address", "")
	// the address also fits the network of a bridge
	g.all("/interface bridge add name=bridge1\n/ip address add address=192.168.0.1/16 interface=bridge1\n" + mgmt)
	g.ask("not decided", "ether4", "192.168.101.104", nil, "path_unknown", "")
}

// fetchHook runs before each configuration backup of a test.
func fetchHook(t *testing.T) *atomic.Pointer[func(*cfgbackup.Result)] {
	var hook atomic.Pointer[func(*cfgbackup.Result)]
	fetch := web.FetchConfig
	t.Cleanup(func() { web.FetchConfig = fetch }) // call this before newOpsEnv: its wait comes first
	web.FetchConfig = func(ctx context.Context, tg cfgbackup.Target) (*cfgbackup.Result, error) {
		r, err := fetch(ctx, tg)
		if h := hook.Load(); h != nil && r != nil {
			(*h)(r)
		}
		return r, err
	}
	return &hook
}

// The database is away when an action ends: its end is stored later, and
// the device is free again without a restart of the server.
func TestOpsStoreRetry(t *testing.T) {
	hook := fetchHook(t)
	old := web.OpStoreRetry
	t.Cleanup(func() { web.OpStoreRetry = old })
	web.OpStoreRetry = 1200 * time.Millisecond
	d := netopstest.NewRouterOS(t)
	e := newOpsEnv(t, "mikrotik", &d.Server, fivePorts)
	ctx := context.Background()
	away := func(*cfgbackup.Result) { _, _ = e.st.Pool().Exec(ctx, `ALTER TABLE net_ops RENAME TO net_ops_away`) }
	hook.Store(&away)
	_, a := e.post(`{"op":"config.backup_now"}`)
	time.Sleep(5500 * time.Millisecond) // longer than three tries
	hook.Store(nil)
	if _, err := e.st.Pool().Exec(ctx, `ALTER TABLE net_ops_away RENAME TO net_ops`); err != nil {
		t.Fatal(err)
	}
	e.srv.WaitNotifications()
	if o := e.op(t, a.ID); o.Status != "done" {
		t.Fatalf("%+v", o)
	}
	if a := e.run(t, `{"op":"config.backup_now"}`); a.Status != "done" {
		t.Fatalf("the device is still blocked: %+v", a)
	}
}

// The token is revoked (or its user stopped) while the backup runs.
func TestOpsTokenStopped(t *testing.T) {
	for name, sql := range map[string]string{
		"revoked":    `DELETE FROM api_tokens WHERE ops`,
		"expired":    `UPDATE api_tokens SET expires_at='2020-01-01' WHERE ops`,
		"permission": `UPDATE api_tokens SET ops=false`,
		"disabled":   `UPDATE users SET disabled=true`,
		"demoted":    `UPDATE users SET role='viewer'`,
	} {
		t.Run(name, func(t *testing.T) {
			hook := fetchHook(t)
			d := netopstest.NewRouterOS(t)
			e := newOpsEnv(t, "mikrotik", &d.Server, fivePorts)
			ctx := context.Background()
			stop := func(*cfgbackup.Result) {
				if _, err := e.st.Pool().Exec(ctx, sql); err != nil {
					t.Error(err)
				}
			}
			hook.Store(&stop)
			_, a := e.post(reboot)
			e.srv.WaitNotifications()
			o, err := e.st.NetOpByID(ctx, a.ID)
			if err != nil || o.Status != "failed" || !strings.Contains(o.Result, "Nothing was changed: the API token or its user") || len(d.Commands()) != 0 {
				t.Fatalf("%+v %v, commands %v", o, err, d.Commands())
			}
		})
	}
}

// Only a configuration read to its end counts as the fresh backup, also when
// an older one is stored.
func TestOpsIncompleteBackup(t *testing.T) {
	hook := fetchHook(t)
	d := netopstest.NewRouterOS(t)
	e := newOpsEnv(t, "mikrotik", &d.Server, fivePorts)
	ctx := context.Background()
	if a := e.run(t, `{"op":"config.backup_now"}`); a.Status != "done" {
		t.Fatalf("%+v", a)
	}
	whole, _ := e.st.LatestConfig(ctx, e.dev)
	cut := func(r *cfgbackup.Result) { r.Text, r.Incomplete = "/interface bridge add name=bridge1\n", true }
	hook.Store(&cut)
	for _, body := range []string{reboot, `{"op":"config.backup_now"}`} {
		if a := e.run(t, body); a.Status != "failed" || !strings.Contains(a.Result, "did not send the whole configuration") {
			t.Fatalf("%s: %+v", body, a)
		}
	}
	if v, _ := e.st.LatestConfig(ctx, e.dev); v.ID != whole.ID || len(d.Commands()) != 0 {
		t.Fatalf("version %d, commands %v", v.ID, d.Commands())
	}
	// the backup of the console itself keeps it, marked, and the last whole
	// configuration stays the one that counts
	e.admin.post("/devices/" + strconv.FormatInt(e.dev, 10) + "/backup/run")
	if vs, _ := e.st.ConfigVersions(ctx, e.dev); len(vs) != 2 || !vs[0].Incomplete || vs[1].Incomplete {
		t.Fatalf("versions: %+v", vs)
	}
	if v, _ := e.st.LatestConfig(ctx, e.dev); v.ID != whole.ID {
		t.Fatal("an incomplete configuration counts as the last one")
	}
}

// One machine under two names: one action at a time.
func TestOpsSameMachine(t *testing.T) {
	hook := fetchHook(t)
	d := netopstest.NewRouterOS(t)
	e := newOpsEnv(t, "mikrotik", &d.Server, fivePorts)
	ctx := context.Background()
	twin, err := e.st.CreateDevice(ctx, store.DeviceInput{Name: "edge again", Address: "localhost", Kind: "router"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.Pool().Exec(ctx, `INSERT INTO device_ops_access(device_id, allowed) VALUES($1, true)`, twin); err != nil {
		t.Fatal(err)
	}
	_ = e.st.SaveDeviceBackup(ctx, store.DeviceBackup{DeviceID: twin, Enabled: true, Method: "mikrotik", Port: d.Port, User: "backup", Secret: "backup-pw"}, false, false)
	_ = e.st.BackupRan(ctx, twin, e.now, d.HostKey, nil)
	gate := make(chan struct{})
	wait := func(*cfgbackup.Result) { <-gate }
	hook.Store(&wait)
	first := e.dev
	_, a := e.post(`{"op":"config.backup_now"}`)
	e.dev = twin
	e.refused(t, "the same machine", `{"op":"config.backup_now"}`, 409, "busy")
	hook.Store(nil)
	close(gate)
	e.srv.WaitNotifications()
	if o := e.op(t, a.ID); o.Status != "done" {
		t.Fatalf("%+v", o)
	}
	if a := e.run(t, `{"op":"config.backup_now"}`); a.Status != "done" {
		t.Fatalf("afterwards: %+v", a)
	}
	e.dev = first
}

// Nothing restarts the console while an action runs.
func TestOpsHoldRestart(t *testing.T) {
	d := netopstest.NewRouterOS(t)
	e := newOpsEnv(t, "mikrotik", &d.Server, fivePorts)
	ctx := context.Background()
	e.srv.DataDir = t.TempDir()
	e.srv.HelperAvailable = func() bool { return true }
	e.srv.Version = "1.0.0"
	if err := e.st.SetSetting(ctx, "server_updates", web.UpdateSettings{Auto: true}); err != nil {
		t.Fatal(err)
	}
	op, _, err := e.st.CreateNetOp(ctx, store.NetOp{DeviceID: e.dev, Op: "device.reboot", Key: "x"}, 20)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range [][]string{{"/settings/restart"}, {"/settings/os", "do", "reboot"}, {"/settings/os", "do", "upgrade"}, {"/settings/timezone", "timezone", "UTC"}} {
		e.admin.post(p[0], p[1:]...)
		if helper.Pending(e.srv.DataDir) {
			t.Fatalf("%v was sent to the helper", p)
		}
		if b := e.admin.get("/settings/network").body; !strings.Contains(b, "A network action is running on a device") {
			t.Errorf("%v: no message", p)
		}
	}
	if !e.srv.AutoInstall(ctx, "1.0.1") || helper.Pending(e.srv.DataDir) {
		t.Fatal("the automatic update did not wait")
	}
	// what does not restart the console still works
	e.admin.post("/settings/os", "do", "status")
	if !helper.Pending(e.srv.DataDir) {
		t.Fatal("the OS status was held back too")
	}
	// and no action starts while a request waits for the helper
	e.srv.DataDir = t.TempDir()
	if _, err := e.st.FinishNetOp(ctx, op.ID, store.OpDone, ""); err != nil {
		t.Fatal(err)
	}
	if e.srv.AutoInstall(ctx, "1.0.1") || !helper.Pending(e.srv.DataDir) {
		t.Fatal("the automatic update did not start afterwards")
	}
	if r, a := e.post(reboot); r.code != 503 || a.Code != "stopping" {
		t.Fatalf("an action started before the restart: %d %s", r.code, r.body)
	}
}
