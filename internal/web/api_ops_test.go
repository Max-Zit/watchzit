package web_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/cfgbackup"
	"github.com/max-zit/watchzit/internal/netops"
	"github.com/max-zit/watchzit/internal/netops/netopstest"
	"github.com/max-zit/watchzit/internal/poller"
	"github.com/max-zit/watchzit/internal/store"
	"github.com/max-zit/watchzit/internal/web"
)

const (
	macMe      = "02:00:00:00:00:50"
	macGW      = "02:00:00:00:00:54"
	macPrinter = "02:00:00:00:00:33"
	macPC      = "02:00:00:00:00:99"
)

// opsEnv is a console with one device (a fake one) that may be changed.
type opsEnv struct {
	*env
	admin  *client
	secret string
	token  string // operator with the permission
	dev    int64
	key    int
}

func quickOps(t *testing.T) {
	old := web.NetOpsTiming
	web.NetOpsTiming = netops.Timing{Safety: 1200 * time.Millisecond, Grace: 3 * time.Second, Boot: 3 * time.Second, Update: 3 * time.Second, Notice: 900 * time.Millisecond, Offer: 2 * time.Second,
		Connect: 3 * time.Second, Conn: 10 * time.Second, Command: 4 * time.Second, Retry: 60 * time.Millisecond, Settle: 20 * time.Millisecond, Quiet: 60 * time.Millisecond}
	t.Cleanup(func() { web.NetOpsTiming = old })
	t.Cleanup(web.SetLocalPath(""))
	t.Cleanup(web.SetHosts(nil, nil))
}

func newOpsEnv(t *testing.T, vendor string, s *netopstest.Server, ports []string) *opsEnv {
	t.Helper()
	quickOps(t)
	ctx := context.Background()
	e := &opsEnv{env: newEnv(t)}
	// before the package variables are put back; e.srv may be another by then
	t.Cleanup(func() { e.srv.WaitNotifications() })
	e.admin, e.secret = e.setupAdmin("192.168.1.10")
	var err error
	if e.dev, err = e.st.CreateDevice(ctx, store.DeviceInput{Name: "edge", Address: s.Host, Kind: "router"}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveDeviceBackup(ctx, store.DeviceBackup{DeviceID: e.dev, Enabled: true, Method: vendor, Port: s.Port, User: "backup", Secret: "backup-pw"}, false, false); err != nil {
		t.Fatal(err)
	}
	if err := e.st.BackupRan(ctx, e.dev, e.now, s.HostKey, nil); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveDeviceOps(ctx, store.DeviceOps{DeviceID: e.dev, Allowed: true, User: "writer", Secret: "writer-pw"}, false); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetSetting(ctx, "net_ops", web.NetOpsSettings{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	var ifs []store.Interface
	for i, p := range ports {
		ifs = append(ifs, store.Interface{Index: i + 1, Name: p, Descr: p, Type: 6, OperUp: true})
	}
	ifs = append(ifs, store.Interface{Index: 90, Name: "bridge1", Type: 209}, store.Interface{Index: 91, Name: "bond1", Type: 161})
	if err := e.st.SetInterfaces(ctx, e.dev, ifs); err != nil {
		t.Fatal(err)
	}
	e.topo(t, nil)
	_, e.token, err = e.st.CreateOpsToken(ctx, userID(t, e.env, "admin"), "central", "operator", 30)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// topo stores the tables of the device: WatchZit behind port 1, the gateway
// behind port 2, a PC behind port 5.
func (e *opsEnv) topo(t *testing.T, nb []store.TopoNeighbour, fdb ...store.TopoFDB) {
	t.Helper()
	if nb == nil {
		nb = []store.TopoNeighbour{}
	}
	fdb = append(fdb, store.TopoFDB{IfIndex: 1, MAC: macMe}, store.TopoFDB{IfIndex: 2, MAC: macGW}, store.TopoFDB{IfIndex: 5, MAC: macPC})
	arp := []store.TopoARP{{Address: netip.MustParseAddr("10.0.0.250"), MAC: macMe, IfIndex: 90}, {Address: netip.MustParseAddr("10.0.0.254"), MAC: macGW, IfIndex: 90}}
	if err := e.st.SetTopology(context.Background(), e.dev, e.now, nb, fdb, arp); err != nil {
		t.Fatal(err)
	}
}

type opAnswer struct {
	ID       int64
	Status   string
	Result   string
	Reverted bool
	Left     string `json:"may_be_left_on_device"`
	Log      []store.NetOpLine
	Error    string
	Code     string
}

// post sends an action with a new key.
func (e *opsEnv) post(body string) (resp, opAnswer) {
	e.key++
	return e.postKey(body, "key-"+strconv.Itoa(e.key))
}

func (e *opsEnv) postKey(body, key string) (resp, opAnswer) {
	r := e.apiFrom("192.168.1.60", e.token, "POST", fmt.Sprintf("/api/v1/devices/%d/ops", e.dev), body, map[string]string{"Idempotency-Key": key})
	var a opAnswer
	_ = json.Unmarshal([]byte(r.body), &a)
	return r, a
}

// run sends an action and waits for its end.
func (e *opsEnv) run(t *testing.T, body string) opAnswer {
	t.Helper()
	r, a := e.post(body)
	if r.code != http.StatusAccepted || r.hdr.Get("Location") != fmt.Sprintf("/api/v1/ops/%d", a.ID) {
		t.Fatalf("%s: %d %s", body, r.code, r.body)
	}
	e.srv.WaitNotifications()
	return e.op(t, a.ID)
}

func (e *opsEnv) op(t *testing.T, id int64) opAnswer {
	t.Helper()
	r := e.apiFrom("192.168.1.60", e.token, "GET", fmt.Sprintf("/api/v1/ops/%d", id), "", nil)
	var a opAnswer
	if err := json.Unmarshal([]byte(r.body), &a); err != nil || r.code != 200 {
		t.Fatalf("op %d: %d %s", id, r.code, r.body)
	}
	return a
}

func (e *opsEnv) refused(t *testing.T, name, body string, status int, code string) {
	t.Helper()
	r, a := e.post(body)
	if r.code != status || a.Code != code || a.Error == "" {
		t.Errorf("%s: %d %s, want %d %s", name, r.code, r.body, status, code)
	}
}

func disable(port string) string {
	b, _ := json.Marshal(map[string]any{"op": "port.disable", "params": map[string]string{"port": port}})
	return string(b)
}

var fivePorts = []string{"ether1", "ether2", "ether3", "ether4", "ether5"}

const reboot = `{"op":"device.reboot"}`

func TestOpsMikroTik(t *testing.T) {
	d := netopstest.NewRouterOS(t)
	e := newOpsEnv(t, "mikrotik", &d.Server, fivePorts)
	ctx := context.Background()
	a := e.run(t, disable("ether5"))
	if a.Status != "done" || a.Reverted || a.Left != "" || !d.Off("ether5") {
		t.Fatalf("disable: %+v", a)
	}
	if v, _ := e.st.LatestConfig(ctx, e.dev); v == nil || len(a.Log) == 0 || !strings.Contains(a.Log[0].Text, "backed up") {
		t.Fatalf("no backup first: %+v", a.Log)
	}
	if a := e.run(t, `{"op":"port.enable","params":{"port":"ether5"}}`); a.Status != "done" || d.Off("ether5") {
		t.Fatalf("enable: %+v", a)
	}
	if a := e.run(t, `{"op":"config.backup_now"}`); a.Status != "done" || !strings.Contains(a.Result, "has not changed") {
		t.Fatalf("backup: %+v", a)
	}
	if a := e.run(t, reboot); a.Status != "done" {
		t.Fatalf("reboot: %+v", a)
	}
	d.With(func() { d.Boot = d.Boot.Add(-time.Hour) })
	if a := e.run(t, `{"op":"firmware.update","params":{"version":"7.16.2"}}`); a.Status != "done" || !strings.Contains(a.Result, "no automatic way back") {
		t.Fatalf("firmware: %+v", a)
	}
	e.refused(t, "ap.reboot on a router", `{"op":"ap.reboot"}`, 409, "not_ap")
	r := e.apiFrom("192.168.1.60", e.token, "GET", fmt.Sprintf("/api/v1/devices/%d/ops", e.dev), "", nil)
	if strings.Count(r.body, `"status":"done"`) != 5 {
		t.Fatalf("list: %s", r.body)
	}
	au := e.admin.get("/audit?q=net.op").body
	for _, s := range []string{"admin (API token central)", "action #1 on edge: port.disable", "with the saved login", "net.op.result", "net.op.refused"} {
		if !strings.Contains(strings.ReplaceAll(au, "&#34;", `"`), s) {
			t.Errorf("audit lacks %q", s)
		}
	}
	page := e.admin.get(fmt.Sprintf("/devices/%d", e.dev)).body
	if !strings.Contains(page, "port.disable ether5") || strings.Contains(page, "writer-pw") {
		t.Error("device page")
	}

	// a failed backup stops everything
	d.With(func() { d.Config = "not enough permissions (9)\n" })
	n := len(d.Commands())
	if a := e.run(t, disable("ether5")); a.Status != "failed" || !strings.Contains(a.Result, "Nothing was changed") || len(d.Commands()) != n {
		t.Fatalf("after a failed backup: %+v", a)
	}
}

func TestOpsRevertAndSource(t *testing.T) {
	d := netopstest.NewRouterOS(t)
	e := newOpsEnv(t, "mikrotik", &d.Server, fivePorts)
	d.With(func() { d.CutPort, d.Fires = "ether5", 500*time.Millisecond })
	if a := e.run(t, disable("ether5")); a.Status != "reverted" || !a.Reverted || d.Off("ether5") || a.Left != "" {
		t.Fatalf("%+v", a)
	}
	// where the device sees WatchZit come from decides, whatever this
	// server believes: behind the port itself, or nowhere to be found
	d.With(func() { d.From, d.CutPort = "10.0.0.77", "" })
	if a := e.run(t, disable("ether5")); a.Status != "failed" || !strings.Contains(a.Result, "cannot tell") && !strings.Contains(a.Result, "through this port") {
		t.Fatalf("unknown source: %+v", a)
	}
	if err := e.st.SetTopology(context.Background(), e.dev, e.now, nil, nil, []store.TopoARP{{Address: netip.MustParseAddr("10.0.0.77"), MAC: macPC, IfIndex: 90}}); err != nil {
		t.Fatal(err)
	}
	if a := e.run(t, disable("ether5")); a.Status != "failed" || !strings.Contains(a.Result, "through this port") {
		t.Fatalf("own path: %+v", a)
	}
	if d.Off("ether5") {
		t.Fatal("the port was switched off")
	}
}

func TestOpsCisco(t *testing.T) {
	d := netopstest.NewIOS(t)
	var ports []string
	for i := 1; i <= 5; i++ {
		ports = append(ports, fmt.Sprintf("GigabitEthernet0/%d", i))
	}
	e := newOpsEnv(t, "cisco", &d.Server, ports)
	if a := e.run(t, disable("GigabitEthernet0/5")); a.Status != "done" || !d.SavedOff("GigabitEthernet0/5") {
		t.Fatalf("disable: %+v", a)
	}
	if a := e.run(t, `{"op":"port.enable","params":{"port":"GigabitEthernet0/5"}}`); a.Status != "done" {
		t.Fatalf("enable: %+v", a)
	}
	if a := e.run(t, reboot); a.Status != "done" {
		t.Fatalf("reboot: %+v", a)
	}
	e.refused(t, "firmware", `{"op":"firmware.update"}`, 409, "vendor")
	e.refused(t, "gateway port", disable("GigabitEthernet0/2"), 409, "port_uplink")
	d.With(func() { d.Ports["GigabitEthernet0/3"] = true })
	if a := e.run(t, reboot); a.Status != "failed" || !strings.Contains(a.Result, "not saved") {
		t.Fatalf("unsaved: %+v", a)
	}
}

// TestOpsRefusals: every precondition has its own answer, and a refused
// request reaches neither the device nor the table of actions.
func TestOpsRefusals(t *testing.T) {
	d := netopstest.NewRouterOS(t)
	e := newOpsEnv(t, "mikrotik", &d.Server, fivePorts)
	ctx := context.Background()
	pool := e.st.Pool()
	sql := func(q string, a ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, q, a...); err != nil {
			t.Fatal(err)
		}
	}
	// the token
	admin := userID(t, e.env, "admin")
	_, plain, _ := e.st.CreateAPIToken(ctx, admin, "plain", "admin", 30)
	_, viewer, _ := e.st.CreateAPIToken(ctx, admin, "viewer", "viewer", 30)
	path := fmt.Sprintf("/api/v1/devices/%d/ops", e.dev)
	if r := e.apiFrom("192.168.1.60", plain, "POST", path, reboot, map[string]string{"Idempotency-Key": "a"}); r.code != 403 || !strings.Contains(r.body, "token_ops") {
		t.Errorf("token without the permission: %d %s", r.code, r.body)
	}
	for _, m := range []string{"POST", "GET"} {
		if r := e.apiFrom("192.168.1.60", viewer, m, path, reboot, map[string]string{"Idempotency-Key": "b"}); r.code != 403 {
			t.Errorf("viewer %s: %d", m, r.code)
		}
	}
	if r := e.apiFrom("192.168.1.60", e.token, "POST", path, reboot, nil); r.code != 400 || !strings.Contains(r.body, "idempotency_key") {
		t.Errorf("no key: %d %s", r.code, r.body)
	}
	if _, _, err := e.st.CreateOpsToken(ctx, admin, "x", "viewer", 30); err == nil {
		t.Error("a viewer token with network actions")
	}

	// the body
	for _, b := range []string{``, `{`, `[]`, `{"op":"device.reboot","x":1}`, `{"op":"device.reboot"}{}`, `{"op":"device.reboot","params":{"cmd":"x"}}`} {
		e.refused(t, "body "+b, b, 400, "body")
	}
	e.refused(t, "op", `{"op":"system.reset"}`, 400, "op")
	e.refused(t, "no port", `{"op":"port.disable"}`, 400, "params")
	e.refused(t, "port not wanted", `{"op":"device.reboot","params":{"port":"ether5"}}`, 400, "params")
	e.refused(t, "bad version", `{"op":"firmware.update","params":{"version":"7.1; x"}}`, 400, "params")
	e.refused(t, "credential for a backup", `{"op":"config.backup_now","credential":{"username":"a","password":"b"}}`, 400, "credential")
	e.refused(t, "empty credential", `{"op":"device.reboot","credential":{"username":"a","password":""}}`, 400, "credential")

	// injection attempts in the port name
	for _, p := range []string{`ether5"; /system reset-configuration; "`, `ether5]`, "ether5\n/system reboot", `$[/system reboot]`, `ether5\`, "ether5;", "*5", "ether5 ", "éther5"} {
		e.refused(t, "injection "+p, disable(p), 400, "port_name")
	}
	for _, p := range []string{"ether9", "Ether5", "ether"} {
		e.refused(t, "unknown "+p, disable(p), 400, "port_unknown")
	}
	e.refused(t, "bridge", disable("bridge1"), 400, "port_kind")
	e.refused(t, "bond", disable("bond1"), 400, "port_kind")
	e.refused(t, "enable a bridge", `{"op":"port.enable","params":{"port":"bridge1"}}`, 400, "port_kind")

	// the settings, one at a time
	step := func(name, off, on string, status int, code, body string) {
		t.Helper()
		sql(off, e.dev)
		e.refused(t, name, body, status, code)
		sql(on, e.dev)
	}
	step("console switch", `UPDATE settings SET value='{"enabled":false}' WHERE key='net_ops' AND $1::bigint > 0`, `UPDATE settings SET value='{"enabled":true}' WHERE key='net_ops' AND $1::bigint > 0`, 403, "ops_off", reboot)
	step("device switch", `UPDATE device_ops_access SET allowed=false WHERE device_id=$1`, `UPDATE device_ops_access SET allowed=true WHERE device_id=$1`, 403, "device_off", reboot)
	step("paused", `UPDATE devices SET paused=true WHERE id=$1`, `UPDATE devices SET paused=false WHERE id=$1`, 409, "paused", reboot)
	sql(`INSERT INTO devices(name, address, kind, status, status_since) VALUES('coll','10.0.0.9','server','up',now())`)
	step("collector", `UPDATE devices SET collector_id=(SELECT id FROM devices WHERE name='coll') WHERE id=$1`, `UPDATE devices SET collector_id=NULL WHERE id=$1`, 409, "collector", reboot)
	step("backup off", `UPDATE device_backup SET enabled=false WHERE device_id=$1`, `UPDATE device_backup SET enabled=true WHERE device_id=$1`, 409, "no_backup", reboot)
	step("vendor", `UPDATE device_backup SET method='fortigate' WHERE device_id=$1`, `UPDATE device_backup SET method='mikrotik' WHERE device_id=$1`, 409, "vendor", reboot)
	step("no login", `UPDATE device_ops_access SET username='' WHERE device_id=$1`, `UPDATE device_ops_access SET username='writer' WHERE device_id=$1`, 409, "no_login", reboot)
	sql(`UPDATE device_backup SET host_key='' WHERE device_id=$1`, e.dev)
	e.refused(t, "no host key", reboot, 409, "host_key")
	if r := e.apiFrom("192.168.1.60", e.token, "POST", "/api/v1/devices/999/ops", reboot, map[string]string{"Idempotency-Key": "z"}); r.code != 404 {
		t.Errorf("no such device: %d", r.code)
	}
	sql(`DELETE FROM device_backup WHERE device_id=$1`, e.dev)
	e.refused(t, "no backup", reboot, 409, "no_backup")

	var n int
	_ = pool.QueryRow(ctx, `SELECT count(*) FROM net_ops`).Scan(&n)
	if n != 0 || d.Connections() != 0 {
		t.Fatalf("%d actions stored, %d connections", n, d.Connections())
	}
}

// TestOpsPortGuard: which ports may not be switched off.
func TestOpsPortGuard(t *testing.T) {
	d := netopstest.NewRouterOS(t)
	e := newOpsEnv(t, "mikrotik", &d.Server, fivePorts)
	ctx := context.Background()
	conf := func(extra string) {
		t.Helper()
		if _, err := e.st.AddConfigVersion(ctx, store.ConfigVersion{DeviceID: e.dev, At: e.now, Hash: extra, Content: d.Exported() + extra}, 0); err != nil {
			t.Fatal(err)
		}
	}
	conf("")
	e.refused(t, "gateway", disable("ether2"), 409, "port_uplink")
	undo := web.SetLocalPath("10.0.0.250")
	e.refused(t, "own address", disable("ether1"), 409, "port_own_path")
	undo()
	undo = web.SetLocalPath("172.20.1.1", macPC)
	e.refused(t, "own MAC", disable("ether5"), 409, "port_own_path")
	undo()

	// another monitored device behind the port: its MAC, then only its address
	printer, err := e.st.CreateDevice(ctx, store.DeviceInput{Name: "printer", Address: "10.0.0.33", Kind: "printer"})
	if err != nil {
		t.Fatal(err)
	}
	e.topo(t, nil, store.TopoFDB{IfIndex: 3, MAC: macPrinter})
	_ = e.st.SetInterfaces(ctx, printer, []store.Interface{{Index: 1, Name: "eth0", MAC: macPrinter, Type: 6}})
	e.refused(t, "a monitored device", disable("ether3"), 409, "port_link")

	e.refused(t, "a port with an unknown peer", disable("ether4"), 409, "port_unseen")

	// neighbours
	e.topo(t, []store.TopoNeighbour{{IfIndex: 4, LocalPort: "ether4", Name: "phone", Via: "LLDP"}}, store.TopoFDB{IfIndex: 3, MAC: macPrinter})
	e.refused(t, "a neighbour", disable("ether4"), 409, "port_link")
	e.topo(t, []store.TopoNeighbour{{IfIndex: 90, LocalPort: "bridge1", Name: "sw", MAC: macPC, Via: "MikroTik"}}, store.TopoFDB{IfIndex: 3, MAC: macPrinter})
	e.refused(t, "a neighbour heard on the bridge", disable("ether5"), 409, "port_link")

	// many MACs: a switch
	var many []store.TopoFDB
	for i := range 12 {
		many = append(many, store.TopoFDB{IfIndex: 4, MAC: fmt.Sprintf("02:00:00:00:01:%02x", i)})
	}
	e.topo(t, nil, append(many, store.TopoFDB{IfIndex: 3, MAC: macPrinter})...)
	e.refused(t, "many MACs", disable("ether4"), 409, "port_uplink")
	e.topo(t, nil, store.TopoFDB{IfIndex: 3, MAC: macPrinter})

	// spanning tree
	if err := e.st.SetSTP(ctx, e.dev, []store.STPTree{{RootPort: 4, Ports: []store.STPPort{{IfIndex: 5, Role: "alternate"}}}}); err != nil {
		t.Fatal(err)
	}
	e.refused(t, "root port", disable("ether4"), 409, "port_uplink")
	e.refused(t, "alternate port", disable("ether5"), 409, "port_uplink")
	_ = e.st.SetSTP(ctx, e.dev, nil)

	// the saved configuration
	for extra, code := range map[string]string{
		"/interface bonding add mode=802.3ad name=bond1 slaves=ether4,ether5\n": "port_lag",
		"/ip dhcp-client add interface=ether5\n":                                "port_uplink",
		"/interface list member add interface=ether5 list=WAN\n":                "port_uplink",
		"/ip address add address=10.7.0.1/24 interface=ether5\n":                "port_address",
	} {
		conf(extra)
		e.refused(t, extra, disable("ether5"), 409, code)
	}
	conf("")

	// a link on a map, with its port, without one, and one that is known
	link := func(port int, other int64) {
		t.Helper()
		_, _ = e.st.Pool().Exec(ctx, `DELETE FROM maps`)
		mid, err := e.st.CreateMap(ctx, "m", "admin")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.st.SaveMapLayout(ctx, mid, &store.MapLayout{Nodes: []store.MapNode{{ID: -1, Kind: store.NodeDevice, DeviceID: e.dev}, {ID: -2, Kind: store.NodeDevice, DeviceID: other, X: 300}},
			Links: []store.MapLink{{ID: -3, A: -1, B: -2, AIf: port, Kind: "copper"}}}); err != nil {
			t.Fatal(err)
		}
	}
	far, _ := e.st.CreateDevice(ctx, store.DeviceInput{Name: "far", Address: "10.0.0.44", Kind: "switch"})
	link(5, far)
	e.refused(t, "a link on a map", disable("ether5"), 409, "port_link")
	link(0, far)
	e.refused(t, "a link without its port", disable("ether5"), 409, "link_unknown")
	// a routed port has no MAC table: the ARP table says where the other end is
	routed := func(port int) {
		t.Helper()
		e.topo(t, nil, store.TopoFDB{IfIndex: 3, MAC: macPrinter})
		if _, err := e.st.Pool().Exec(ctx, `INSERT INTO topo_arp(device_id, address, mac, if_index) VALUES($1, '10.0.0.44', '02:00:00:00:44:44', $2)`, e.dev, port); err != nil {
			t.Fatal(err)
		}
	}
	routed(5)
	e.refused(t, "a monitored device in the ARP table", disable("ether5"), 409, "port_link")
	routed(4)
	if err := e.srv.PortMayGoOff(ctx, e.dev, "ether5"); err != nil {
		t.Fatalf("the other end is behind another port: %v", err)
	}
	link(0, printer) // seen behind ether3
	if _, err := e.st.DeleteDevice(ctx, far); err != nil {
		t.Fatal(err)
	}

	// old or missing data
	e.now = e.now.Add(50 * time.Minute)
	e.refused(t, "old tables", disable("ether5"), 409, "topology_old")
	e.now = e.now.Add(3 * time.Hour)
	e.topo(t, nil)
	e.refused(t, "old interfaces", disable("ether5"), 409, "topology_old")
	e.now = e.now.Add(-3*time.Hour - 50*time.Minute)
	e.topo(t, nil, store.TopoFDB{IfIndex: 3, MAC: macPrinter})
	if a := e.run(t, disable("ether5")); a.Status != "done" {
		t.Fatalf("a port that may go off: %+v", a)
	}
	_, _ = e.st.Pool().Exec(ctx, `DELETE FROM topo_read`)
	e.refused(t, "no tables", disable("ether5"), 409, "topology_missing")
	// switching on needs none of that
	if a := e.run(t, `{"op":"port.enable","params":{"port":"ether5"}}`); a.Status != "done" {
		t.Fatalf("enable: %+v", a)
	}
}

// TestOpsCredential: the login of a request is used and is nowhere in the
// database, the log or an answer.
func TestOpsCredential(t *testing.T) {
	d := netopstest.NewRouterOS(t)
	const pw, user = "Zx9-one-time-secret", "tmpuser77"
	d.AddLogin(user, pw)
	e := newOpsEnv(t, "mikrotik", &d.Server, fivePorts)
	ctx := context.Background()
	var logged syncBuffer
	srv, err := web.New(ctx, e.st, e.db, poller.New(e.st, e.db, slog.New(slog.NewTextHandler(&logged, nil))), slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelDebug})))
	if err != nil {
		t.Fatal(err)
	}
	now := e.now
	srv.SetClock(func() time.Time { return now })
	e.srv, e.h = srv, srv.Handler()
	_, _ = e.st.Pool().Exec(ctx, `UPDATE device_ops_access SET secret=''`)
	cred := func(op, p string) string {
		return fmt.Sprintf(`{"op":%q,"params":{"port":"ether5"},"credential":{"username":%q,"password":%q}}`, op, user, p)
	}
	answers := ""
	r, a := e.post(cred("port.disable", pw))
	answers += r.body
	srv.WaitNotifications()
	if o := e.op(t, a.ID); o.Status != "done" || !d.Off("ether5") {
		t.Fatalf("%+v", o)
	}
	// a wrong one, and bodies that do not parse but hold it
	r, a = e.post(cred("port.enable", pw+"-wrong"))
	answers += r.body
	srv.WaitNotifications()
	if o := e.op(t, a.ID); o.Status != "failed" {
		t.Fatalf("wrong password: %+v", o)
	}
	for _, b := range []string{`{"op":"device.reboot","credential":{"username":"x","` + pw + `":1}}`, `{"op":"device.reboot","credential":"` + pw + `"}`, `{"op":"` + pw + `"}`,
		`{"op":"device.reboot","credential":{"username":"x","password":4711471147114711}}`} {
		r, _ := e.post(b)
		answers += r.body
		if r.code != 400 {
			t.Errorf("%s: %d", b, r.code)
		}
	}
	answers += e.apiFrom("192.168.1.60", e.token, "GET", fmt.Sprintf("/api/v1/devices/%d/ops", e.dev), "", nil).body
	for _, s := range []string{pw, "4711471147114711"} {
		if strings.Contains(answers, s) {
			t.Error("the password is in an answer")
		}
		if strings.Contains(logged.String(), s) {
			t.Error("the password is in the log")
		}
	}
	var dump bytes.Buffer
	if err := e.st.Dump(ctx, &dump); err != nil { // every table
		t.Fatal(err)
	}
	for _, s := range []string{pw, user, "4711471147114711"} {
		if bytes.Contains(dump.Bytes(), []byte(s)) {
			t.Errorf("%q is in the database", s)
		}
	}
	if !bytes.Contains(dump.Bytes(), []byte("port.disable")) {
		t.Fatal("the dump holds no actions: the search proves nothing")
	}
	var hash string
	_ = e.st.Pool().QueryRow(ctx, `SELECT request_hash FROM api_idempotency ORDER BY created_at LIMIT 1`).Scan(&hash)
	line := []byte(fmt.Sprintf("POST\n/api/v1/devices/%d/ops\n\n", e.dev))
	if len(hash) != 64 || slices.Contains(plainHashes(line, []byte(cred("port.disable", pw))), hash) {
		t.Fatal("the idempotency record has a plain hash of the body")
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}
func (b *syncBuffer) String() string { b.mu.Lock(); defer b.mu.Unlock(); return b.b.String() }

// TestOpsOnce: retries do not run twice, one action per device at a time,
// at most 20 an hour — all in the database.
func TestOpsOnce(t *testing.T) {
	// the backup every action starts with waits, so an action surely still
	// runs when the next request comes
	fetch := web.FetchConfig
	t.Cleanup(func() { web.FetchConfig = fetch }) // after the wait of newOpsEnv
	var gate atomic.Pointer[chan struct{}]
	hold := func() func() {
		c := make(chan struct{})
		gate.Store(&c)
		return func() { gate.Store(nil); close(c) }
	}
	web.FetchConfig = func(ctx context.Context, t cfgbackup.Target) (*cfgbackup.Result, error) {
		if c := gate.Load(); c != nil {
			select {
			case <-*c:
			case <-ctx.Done():
			}
		}
		return fetch(ctx, t)
	}
	d := netopstest.NewRouterOS(t)
	e := newOpsEnv(t, "mikrotik", &d.Server, fivePorts)
	ctx := context.Background()
	release := hold()
	r1, a1 := e.postKey(reboot, "same")
	r2, a2 := e.postKey(reboot, "same")
	if r1.code != 202 || r2.code != 202 || a1.ID != a2.ID || r2.hdr.Get("Location") == "" || r2.hdr.Get("Idempotent-Replayed") != "true" {
		t.Fatalf("retry: %s / %s", r1.body, r2.body)
	}
	if r, _ := e.postKey(disable("ether5"), "same"); r.code != 422 {
		t.Fatalf("key with another request: %d", r.code)
	}
	e.refused(t, "while it runs", `{"op":"config.backup_now"}`, 409, "busy")
	release()
	e.srv.WaitNotifications()
	// the answer was lost with the server: the action is not started again
	_, _ = e.st.Pool().Exec(ctx, `DELETE FROM api_idempotency`)
	if r, a := e.postKey(reboot, "same"); r.code != 202 || a.ID != a1.ID {
		t.Fatalf("retry after a crash: %s", r.body)
	}
	if n := strings.Count(strings.Join(d.Commands(), "\n"), "/system reboot"); n != 1 {
		t.Fatalf("restarted %d times", n)
	}

	// two requests at the same moment
	var wg sync.WaitGroup
	codes := make([]int, 2)
	release = hold()
	for i := range codes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, _ := e.postKey(reboot, "both-"+strconv.Itoa(i))
			codes[i] = r.code
		}()
	}
	wg.Wait()
	release()
	e.srv.WaitNotifications()
	slices.Sort(codes)
	if codes[0] != 202 || codes[1] != 409 {
		t.Fatalf("at the same moment: %v", codes)
	}

	for {
		var n int
		_ = e.st.Pool().QueryRow(ctx, `SELECT count(*) FROM net_ops`).Scan(&n)
		if n >= 20 {
			break
		}
		if a := e.run(t, `{"op":"config.backup_now"}`); a.Status != "done" {
			t.Fatalf("%+v", a)
		}
	}
	e.refused(t, "over the limit", `{"op":"config.backup_now"}`, 429, "limit")
	// deleting devices does not make room
	other, _ := e.st.CreateDevice(ctx, store.DeviceInput{Name: "x", Address: "10.0.0.8"})
	if _, err := e.st.DeleteDevice(ctx, e.dev); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.st.CreateNetOp(ctx, store.NetOp{DeviceID: other, Op: "device.reboot", Key: "n"}, 20); err != store.ErrOpLimit {
		t.Fatalf("limit after deleting the device: %v", err)
	}
	e.now = e.now.Add(61 * time.Minute)
	if _, _, err := e.st.CreateNetOp(ctx, store.NetOp{DeviceID: other, Op: "device.reboot", Key: "n"}, 20); err != nil {
		t.Fatalf("an hour later: %v", err)
	}
}

// TestOpsRestart: the server stops in the middle of an action.
func TestOpsRestart(t *testing.T) {
	d := netopstest.NewRouterOS(t)
	e := newOpsEnv(t, "mikrotik", &d.Server, fivePorts)
	d.With(func() { d.CutPort = "ether5" }) // it keeps trying to reach the device
	web.NetOpsTiming.Safety = time.Minute
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	log := slog.New(slog.DiscardHandler)
	srv, err := web.New(ctx, e.st, e.db, poller.New(e.st, e.db, log), log)
	if err != nil {
		t.Fatal(err)
	}
	now := e.now
	srv.SetClock(func() time.Time { return now })
	e.srv, e.h = srv, srv.Handler()
	_, a := e.post(disable("ether5"))
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		off := false
		d.With(func() { off = d.Ports["ether5"] })
		if off {
			break
		}
		if time.Now().After(end) {
			t.Fatal("the port was not switched off")
		}
	}
	stop()
	begin := time.Now()
	srv.WaitNotifications()
	if time.Since(begin) > 5*time.Second {
		t.Fatal("the action did not stop with the server")
	}
	o := e.op(t, a.ID)
	if o.Status != "interrupted" || !strings.Contains(o.Result, "not known") || !strings.Contains(o.Result, "watchzit-op-") || !strings.Contains(o.Left, "ether5") {
		t.Fatalf("%+v", o)
	}
	if r, x := e.post(reboot); r.code != 503 || x.Code != "stopping" {
		t.Fatalf("while stopping: %d %s", r.code, r.body)
	}

	// killed: the next start finds the rows as they were
	pool := e.st.Pool()
	_, _ = pool.Exec(context.Background(), `INSERT INTO net_ops(device_id, device, op, status, safety, username, created_at) VALUES($1,'edge','port.disable','running','the entry X','admin',$2)`, e.dev, e.now)
	other, _ := e.st.CreateDevice(context.Background(), store.DeviceInput{Name: "x", Address: "10.0.0.8"})
	_, _ = pool.Exec(context.Background(), `INSERT INTO net_ops(device_id, device, op, status, username, created_at) VALUES($1,'x','device.reboot','queued','admin',$2)`, other, e.now)
	if err := e.srv.RecoverOps(context.Background()); err != nil {
		t.Fatal(err)
	}
	if o := e.op(t, a.ID+1); o.Status != "interrupted" || !strings.Contains(o.Result, "not known") || !strings.Contains(o.Result, "the entry X") {
		t.Fatalf("running: %+v", o)
	}
	if o := e.op(t, a.ID+2); o.Status != "interrupted" || !strings.Contains(o.Result, "nothing was changed") {
		t.Fatalf("queued: %+v", o)
	}
	if au := e.admin.get("/audit?q=net.op.result").body; strings.Count(au, ": interrupted. ") != 3 {
		t.Fatal("not in the audit log")
	}
}

// TestOpsLoginGuards: the login that may change a device is sealed, never
// shown, and an operator cannot send it elsewhere; a new address or a
// forgotten host key switches the actions off.
func TestOpsLoginGuards(t *testing.T) {
	d := netopstest.NewRouterOS(t)
	e := newOpsEnv(t, "mikrotik", &d.Server, fivePorts)
	ctx := context.Background()
	c := e.admin
	dev := fmt.Sprintf("/devices/%d", e.dev)
	allowed := func() bool { o, _ := e.st.DeviceOpsOf(ctx, e.dev); return o.Allowed }
	if r := c.post(dev+"/ops", "allowed", "1", "user", "rw", "secret", "n3w-write-pw"); r.code != 303 {
		t.Fatalf("save: %d", r.code)
	}
	var sealed string
	_ = e.st.Pool().QueryRow(ctx, `SELECT secret FROM device_ops_access`).Scan(&sealed)
	if !strings.HasPrefix(sealed, "v1:") {
		t.Fatal("not sealed")
	}
	if _, err := e.st.OpenSecret(fmt.Sprintf("device_backup.secret.%d", e.dev), sealed); err == nil {
		t.Fatal("the sealed login opens with another purpose")
	}
	c.post(dev+"/ops", "allowed", "1", "user", "rw") // keeps the password
	if o, _ := e.st.DeviceOpsOf(ctx, e.dev); o.Secret != "n3w-write-pw" || !o.Allowed {
		t.Fatalf("%+v", o)
	}
	if b := c.get(dev).body; strings.Contains(b, "n3w-write-pw") || !strings.Contains(b, `id="ops"`) {
		t.Fatal("device page")
	}

	// only this login on the device: all guards still hold
	if err := e.st.DeleteDeviceBackup(ctx, e.dev); err != nil {
		t.Fatal(err)
	}
	if allowed() {
		t.Fatal("still allowed without the pinned host key")
	}
	if held, _ := e.st.DeviceHoldsSecrets(ctx, e.dev); !held {
		t.Fatal("DeviceHoldsSecrets does not know the login")
	}
	op, _ := newUserClient(t, e.env, c, "oper", "operator", "192.168.1.40")
	if r := op.post(dev+"/edit", "name", "edge", "address", "10.6.6.6", "kind", "router"); r.code != 403 {
		t.Fatalf("an operator moved the device: %d", r.code)
	}
	for _, p := range []string{dev + "/ops", "/settings/security/net-ops", dev + "/collector"} {
		if r := op.post(p, "allowed", "1", "enabled", "1", "collector", "0"); r.code != 403 {
			t.Errorf("operator at %s: %d", p, r.code)
		}
	}
	if b := op.get(dev).body; strings.Contains(b, `name="allowed"`) || strings.Contains(b, `value="rw"`) {
		t.Error("an operator sees the settings")
	}
	// enrollment does not take a device with this login over
	_, _ = e.st.Pool().Exec(ctx, `UPDATE devices SET address='10.0.0.70', kind='server' WHERE id=$1`, e.dev)
	if id := enrollAt(t, e.env, "10.0.0.70"); id == e.dev {
		t.Fatal("an agent took over the device")
	}

	// back on, then off again by a new address and by a forgotten key
	ready := func() {
		t.Helper()
		_ = e.st.SaveDeviceBackup(ctx, store.DeviceBackup{DeviceID: e.dev, Enabled: true, Method: "mikrotik", Port: 22, User: "backup", Secret: "x"}, false, false)
		_ = e.st.BackupRan(ctx, e.dev, e.now, "ssh-ed25519 AAAA", nil)
		if c.post(dev+"/ops", "allowed", "1", "user", "rw"); !allowed() {
			t.Fatal("not allowed")
		}
	}
	if c.post(dev+"/ops", "allowed", "1", "user", "rw"); allowed() {
		t.Fatal("allowed without a backup and its host key")
	}
	ready()
	c.post(dev+"/edit", "name", "edge 2", "address", "10.0.0.70", "kind", "router")
	if !allowed() {
		t.Fatal("another name switched the actions off")
	}
	c.post(dev+"/edit", "name", "edge 2", "address", "10.0.0.71", "kind", "router")
	if allowed() {
		t.Fatal("still allowed at another address")
	}
	ready()
	c.post(dev+"/backup/run", "do", "forget-key")
	if allowed() {
		t.Fatal("still allowed without the host key")
	}
	if a := c.get("/audit?q=device.ops").body; !strings.Contains(a, "the address of the device changed") || !strings.Contains(a, "the SSH host key was forgotten") {
		t.Error("audit")
	}
	c.post(dev+"/ops", "user", "rw", "clear_secret", "1")
	if o, _ := e.st.DeviceOpsOf(ctx, e.dev); o.HasSecret || o.User != "" {
		t.Fatalf("not removed: %+v", o)
	}
}

// TestOpsTokenPage: the permission is chosen when a token is made.
func TestOpsTokenPage(t *testing.T) {
	e := newEnv(t)
	c, secret := e.setupAdmin("192.168.1.10")
	if !strings.Contains(c.get("/account").body, `name="ops"`) {
		t.Fatal("no checkbox")
	}
	mk := func(role, confirm string) resp {
		r := c.post("/account/tokens", "name", "n-"+role, "role", role, "days", "30", "ops", "1", "confirm", confirm)
		e.now = e.now.Add(31 * time.Second)
		return r
	}
	if r := mk("viewer", e.code(secret)); r.code != 400 || apiTokenRE.MatchString(r.body) {
		t.Fatalf("viewer: %d", r.code)
	}
	if r := mk("operator", "000000"); r.code != 400 || apiTokenRE.MatchString(r.body) {
		t.Fatalf("no confirmation: %d", r.code)
	}
	r := mk("operator", e.code(secret))
	tok := apiTokenRE.FindString(r.body)
	if tok == "" || !strings.Contains(r.body, "network actions</span>") {
		t.Fatalf("operator: %d", r.code)
	}
	if _, x, err := e.st.UserByAPIToken(context.Background(), tok, "1.2.3.4"); err != nil || !x.Ops {
		t.Fatalf("%+v %v", x, err)
	}
	_, r = e.makeToken(c, secret, "plain", "admin", "30")
	if _, x, err := e.st.UserByAPIToken(context.Background(), apiTokenRE.FindString(r.body), "1.2.3.4"); err != nil || x.Ops {
		t.Fatalf("a token got the permission unasked: %+v %v", x, err)
	}
	if !strings.Contains(c.get("/audit?q=api.token.create").body, "may start network actions") {
		t.Error("audit")
	}
	if !strings.Contains(c.get(fmt.Sprintf("/users/%d", userID(t, e, "admin"))).body, "network actions</span>") {
		t.Error("user page")
	}
	c.post("/settings/security/net-ops", "enabled", "1")
	if !e.srv.NetOpsAllowed(context.Background()) {
		t.Error("the switch does not work")
	}
	if c.post("/settings/security/net-ops"); e.srv.NetOpsAllowed(context.Background()) {
		t.Error("the switch does not go off")
	}
}

// plainHashes are the unkeyed hashes a stored one must not be.
func plainHashes(line, body []byte) []string {
	var out []string
	for _, b := range [][]byte{body, append(slices.Clone(line), body...)} {
		h := sha256.Sum256(b)
		out = append(out, hex.EncodeToString(h[:]))
	}
	return out
}

// enrollAt enrolls an agent that connects from an address of its own.
func enrollAt(t *testing.T, e *env, addr string) int64 {
	t.Helper()
	ctx := context.Background()
	_, tok, err := e.st.CreateEnrollToken(ctx, "t", 0, 1, 1, "admin")
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	a, err := e.st.EnrollAgent(ctx, tok, pub, "newpc", "Linux", "1.0", []string{addr}, addr)
	if err != nil {
		t.Fatal(err)
	}
	return a.DeviceID
}
