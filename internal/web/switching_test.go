package web_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"html"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/max-zit/watchzit/internal/capture"
	"github.com/max-zit/watchzit/internal/snmp"
	"github.com/max-zit/watchzit/internal/snmpmon"
	"github.com/max-zit/watchzit/internal/store"
)

// uploadCapture posts a file to the capture import.
func (c *client) uploadCapture(name string, data []byte) resp {
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, _ := mw.CreateFormFile("file", name)
	_, _ = fw.Write(data)
	_ = mw.Close()
	r := httptest.NewRequest(http.MethodPost, "http://wz.test/discovery/capture", &body)
	r.RemoteAddr = c.ip + ":50000"
	r.Header.Set("Content-Type", mw.FormDataContentType())
	r.Header.Set("Origin", "http://wz.test")
	for k, v := range c.cookies {
		r.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	w := httptest.NewRecorder()
	c.e.h.ServeHTTP(w, r)
	for _, ck := range w.Result().Cookies() {
		c.cookies[ck.Name] = ck.Value
	}
	return resp{code: w.Code, loc: w.Header().Get("Location"), body: w.Body.String(), hdr: w.Header()}
}

// TestCaptureImport: a capture is read, its hosts added as devices and put
// on a map; other files are refused; only administrators may import.
func TestCaptureImport(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c, _ := e.setupAdmin("192.168.1.10")

	if r := c.uploadCapture("notes.txt", []byte("this is not a capture at all")); r.code != http.StatusSeeOther {
		t.Fatalf("text file: %d", r.code)
	}
	if b := c.get("/discovery/capture").body; !strings.Contains(b, "not a pcap or pcapng capture") {
		t.Fatal("no error for a text file")
	}
	if r := c.uploadCapture("lan.pcap", capture.SampleCapture(false)); r.code != http.StatusSeeOther || r.loc != "/discovery/capture" {
		t.Fatalf("upload: %d %s", r.code, r.loc)
	}
	b := c.get("/discovery/capture").body
	for _, want := range []string{"12 packets read: 6 hosts, 2 LLDP or CDP neighbours, 2 spanning tree roots.", "core-sw1", "Gi1/0/12", "pc-ana", "10.0.0.50",
		"printer-2", "FILESRV", "MikroTik", "Rapid PVST", "4096/00:11:22:33:44:55", "Likely gateway", "10.0.0.1"} {
		if !strings.Contains(b, want) {
			t.Errorf("capture page lacks %q", want)
		}
	}
	// a second capture (pcapng) adds up instead of doubling
	c.uploadCapture("lan.pcapng", capture.SampleCapture(true))
	f, _ := e.st.CaptureFindings(ctx)
	if len(f.Hosts) != 6 || len(f.Neighbours) != 2 || len(f.Roots) != 2 || f.Gateway != "10.0.0.1" {
		t.Fatalf("findings %d hosts %d neighbours %d roots %q", len(f.Hosts), len(f.Neighbours), len(f.Roots), f.Gateway)
	}

	m, err := e.st.CreateMap(ctx, "LAN", "")
	if err != nil {
		t.Fatal(err)
	}
	r := c.post("/discovery/capture/add", "do", "add", "mac", "3c:52:82:00:00:01", "mac", "00:11:22:33:44:8c", "map", itoa64(m))
	if r.code != http.StatusSeeOther {
		t.Fatalf("add: %d", r.code)
	}
	ds, _ := e.st.Devices(ctx, store.DeviceFilter{})
	kinds := map[string]string{}
	for _, d := range ds {
		kinds[d.Name+" "+d.Address] = d.Kind
	}
	if kinds["pc-ana 10.0.0.50"] != "other" || kinds["core-sw1 10.0.0.2"] != "switch" {
		t.Fatalf("devices %v", kinds)
	}
	// the map shows what the capture shows: the capture point linked to the
	// switch (its port and VLAN), the root note at the switch (its LLDP
	// chassis is the root's MAC), the host under it by VLAN, without a link
	l, _ := e.st.MapLayout(ctx, m)
	var sw, pc, point *store.MapNode
	labels := map[string]bool{}
	for i := range l.Nodes {
		n := &l.Nodes[i]
		switch {
		case n.Kind == store.NodeDevice && devName(t, e, n.DeviceID) == "core-sw1":
			sw = n
		case n.Kind == store.NodeDevice && devName(t, e, n.DeviceID) == "pc-ana":
			pc = n
		case n.Kind == store.NodeItem && n.Label == "Capture point":
			point = n
		case n.Kind == store.NodeLabel:
			labels[n.Label] = true
		}
	}
	if sw == nil || pc == nil || point == nil || len(l.Nodes) != 5 {
		t.Fatalf("map nodes %+v", l.Nodes)
	}
	if !labels["Spanning tree root · VLAN 20"] || !labels["No VLAN tag"] {
		t.Fatalf("map labels %v", labels)
	}
	if len(l.Links) != 1 || l.Links[0].A != point.ID || l.Links[0].B != sw.ID || l.Links[0].Label != "Gi1/0/12 · VLAN 20" {
		t.Fatalf("map links %+v", l.Links)
	}
	if pc.Y <= sw.Y || point.Y >= sw.Y {
		t.Fatalf("layout: point %v,%v switch %v,%v host %v,%v", point.X, point.Y, sw.X, sw.Y, pc.X, pc.Y)
	}
	// adding again changes nothing
	c.post("/discovery/capture/add", "do", "add", "mac", "3c:52:82:00:00:01", "map", itoa64(m))
	if l2, _ := e.st.MapLayout(ctx, m); len(l2.Nodes) != 5 || len(l2.Links) != 1 {
		t.Fatalf("second add: %d nodes %d links", len(l2.Nodes), len(l2.Links))
	}
	// the other neighbour becomes a device: linked to the capture point
	c.post("/discovery/capture/add", "do", "add", "mac", "00:aa:bb:cc:dd:01", "map", itoa64(m))
	if l3, _ := e.st.MapLayout(ctx, m); len(l3.Nodes) != 6 || len(l3.Links) != 2 || l3.Links[1].Label != "TenGigabitEthernet1/1/1 · VLAN 30" {
		t.Fatalf("third add: %+v", l3.Links)
	}
	// already devices: not offered again
	if b := c.get("/discovery/capture").body; strings.Contains(b, `value="3c:52:82:00:00:01"`) {
		t.Fatal("a host that is a device can still be chosen")
	}

	// operators may not import
	c.post("/users", "username", "op", "password", "operator password 1", "role", "operator")
	op := e.client("192.168.1.31")
	op.post("/login", "username", "op", "password", "operator password 1")
	e.enroll(op)
	op.post("/account/password", "current", "operator password 1", "password", "new operator pass 1", "password2", "new operator pass 1")
	if r := op.get("/discovery/capture"); r.code != http.StatusForbidden {
		t.Fatalf("operator sees the import: %d", r.code)
	}
	if r := op.uploadCapture("lan.pcap", capture.SampleCapture(false)); r.code != http.StatusForbidden {
		t.Fatalf("operator imported: %d", r.code)
	}

	if r := c.post("/discovery/capture/add", "do", "clear"); r.code != http.StatusSeeOther {
		t.Fatalf("clear: %d", r.code)
	}
	if f, _ := e.st.CaptureFindings(ctx); len(f.Hosts) != 0 {
		t.Fatal("findings not cleared")
	}
}

// TestSwitchingOnDevicePage: spanning tree, port security and access
// points on the device page; access points become devices under their
// controller on its maps.
func TestSwitchingOnDevicePage(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c, _ := e.setupAdmin("192.168.1.10")
	ctl, err := e.st.CreateDevice(ctx, store.DeviceInput{Name: "wlc", Address: "10.0.5.2", Kind: "switch"})
	if err != nil {
		t.Fatal(err)
	}
	_ = e.st.SetInterfaces(ctx, ctl, []store.Interface{{Index: 1, Name: "Gi1/0/1"}, {Index: 2, Name: "Gi1/0/2"}})
	if err := e.st.SetSTP(ctx, ctl, []store.STPTree{{Protocol: "RSTP", BridgeID: "32768/00:11:22:33:44:8c", RootID: "4096/00:11:22:33:44:55", RootPort: 1, TopChanges: 4,
		Ports: []store.STPPort{{IfIndex: 1, Role: store.STPRoot, State: "forwarding"}, {IfIndex: 2, Role: store.STPAlternate, State: "discarding"}}}}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetPortSecurity(ctx, ctl, "cisco", []store.PortSecurity{{Port: "Gi1/0/2", IfIndex: 2, Status: store.PortSecShutdown, Violations: 3, LastMAC: "de:ad:be:ef:00:01", Action: "shutdown"}}); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := e.st.SetWirelessAPs(ctx, ctl, []store.WirelessAP{{MAC: "00:3a:7d:00:00:01", Name: "ap-hall", Address: "10.0.5.11", Up: true, Clients: 7, Channels: "1, 36"},
		{MAC: "00:3a:7d:00:00:02", Name: "ap-gone", Address: "10.0.5.12", Up: true}}); err != nil {
		t.Fatal(err)
	}
	b := c.get("/devices/" + itoa64(ctl)).body
	for _, want := range []string{"Spanning tree", "4096/00:11:22:33:44:55", "Alternate (blocked)", "Discarding", "Port security", "Shut down", "de:ad:be:ef:00:01",
		"Access points", "ap-hall", "1, 36", `action="/devices/` + itoa64(ctl) + `/aps"`} {
		if !strings.Contains(b, want) {
			t.Errorf("device page lacks %q", want)
		}
	}

	m, _ := e.st.CreateMap(ctx, "Floor", "")
	if _, err := e.st.SaveMapLayout(ctx, m, &store.MapLayout{Nodes: []store.MapNode{{ID: -1, Kind: store.NodeDevice, DeviceID: ctl, X: 100, Y: 100}}}); err != nil {
		t.Fatal(err)
	}
	if r := c.post("/devices/"+itoa64(ctl)+"/aps", "do", "add", "mac", "00:3a:7d:00:00:01"); r.code != http.StatusSeeOther {
		t.Fatalf("add aps: %d", r.code)
	}
	aps, _ := e.st.WirelessAPs(ctx, ctl)
	var ap store.WirelessAP
	for _, a := range aps {
		if a.Name == "ap-hall" {
			ap = a
		}
	}
	d, err := e.st.DeviceByID(ctx, ap.DeviceID)
	if err != nil || d.Kind != "accesspoint" || d.Parent != ctl || d.Address != "10.0.5.11" {
		t.Fatalf("ap device %+v %v", d, err)
	}
	l, _ := e.st.MapLayout(ctx, m)
	if len(l.Nodes) != 2 || len(l.Links) != 1 || l.Links[0].Kind != "wireless" || l.Nodes[1].Y <= l.Nodes[0].Y {
		t.Fatalf("map %+v %+v", l.Nodes, l.Links)
	}
	// adding again changes nothing on the map
	c.post("/devices/"+itoa64(ctl)+"/aps", "do", "add", "mac", "00:3a:7d:00:00:01")
	if l, _ := e.st.MapLayout(ctx, m); len(l.Nodes) != 2 || len(l.Links) != 1 {
		t.Fatalf("added twice: %+v", l)
	}
	if r := c.post("/devices/"+itoa64(ctl)+"/aps", "do", "forget", "mac", "00:3a:7d:00:00:02"); r.code != http.StatusSeeOther {
		t.Fatalf("forget: %d", r.code)
	}
	if aps, _ := e.st.WirelessAPs(ctx, ctl); len(aps) != 1 {
		t.Fatalf("forgotten ap still listed: %+v", aps)
	}

	// the map shows the blocked port dashed
	live, err := e.st.DevicePorts(ctx, []int64{ctl})
	if err != nil || !live[ctl][2].STPAll || live[ctl][1].STPAll {
		t.Fatalf("live ports %+v %v", live[ctl], err)
	}
	// the interface check's latest result wins over the interface list read
	// at the last device refresh: a port switched off, a link gone down
	for _, tc := range []struct {
		idx          int
		status, text string
		up, admin    bool
	}{{1, store.StatusUp, "disabled", false, false}, {2, store.StatusDown, "link down", false, true}} {
		id, err := e.st.CreateCheck(ctx, ctl, store.CheckInput{Type: store.CheckSNMPIf, Name: "if " + itoa64(int64(tc.idx)), Params: store.CheckParams{IfIndex: tc.idx}, IntervalS: 60})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.st.SaveResults(ctx, []store.CheckResult{{CheckID: id, At: e.now, Status: tc.status, Text: tc.text}}); err != nil {
			t.Fatal(err)
		}
		live, _ := e.st.DevicePorts(ctx, []int64{ctl})
		if p := live[ctl][tc.idx]; p.Up != tc.up || p.Admin != tc.admin {
			t.Fatalf("port %d after %q: up %v admin %v", tc.idx, tc.text, p.Up, p.Admin)
		}
	}
	// and the role and state of each port, and the root bridge (per VLAN with PVST+)
	if r := live[ctl][2].STPRoles; len(r) != 1 || r[0].Role != store.STPAlternate || r[0].State != "discarding" || r[0].VLAN != 0 {
		t.Fatalf("roles of port 2: %+v", r)
	}
	core, _ := e.st.CreateDevice(ctx, store.DeviceInput{Name: "core", Address: "10.0.5.1", Kind: "switch"})
	_ = e.st.SetInterfaces(ctx, core, []store.Interface{{Index: 7, Name: "Gi0/7"}})
	if err := e.st.SetSTP(ctx, core, []store.STPTree{
		{VLAN: 10, Protocol: "Rapid PVST+", BridgeID: "4106/00:11:22:33:44:55", RootID: "4106/00:11:22:33:44:55", Ports: []store.STPPort{{IfIndex: 7, Role: store.STPDesignated, State: "forwarding"}}},
		{VLAN: 20, Protocol: "Rapid PVST+", BridgeID: "32788/00:11:22:33:44:55", RootID: "4116/00:11:22:33:44:8c", RootPort: 7, Ports: []store.STPPort{{IfIndex: 7, Role: store.STPRoot, State: "forwarding"}}},
	}); err != nil {
		t.Fatal(err)
	}
	l, _ = e.st.MapLayout(ctx, m)
	l.Nodes = append(l.Nodes, store.MapNode{ID: -5, Kind: store.NodeDevice, DeviceID: core, X: 300, Y: 100})
	if _, err := e.st.SaveMapLayout(ctx, m, l); err != nil {
		t.Fatal(err)
	}
	var ml store.MapLive
	if err := json.Unmarshal([]byte(c.get("/maps/"+itoa64(m)+"/live").body), &ml); err != nil {
		t.Fatal(err)
	}
	if d := ml.Devices[core]; d == nil || len(d.STPRoot) != 1 || d.STPRoot[0] != 10 || d.STPTrees != 2 {
		t.Fatalf("core root trees: %+v", d)
	}
	if d := ml.Devices[ctl]; d == nil || len(d.STPRoot) != 0 || d.STPTrees != 1 {
		t.Fatalf("wlc is no root: %+v", d)
	}
	if r := ml.Ports[core][7].STPRoles; len(r) != 2 || r[0].VLAN != 10 || r[0].Role != store.STPDesignated || r[1].VLAN != 20 || r[1].Role != store.STPRoot {
		t.Fatalf("roles of core Gi0/7: %+v", r)
	}
}

// TestSwitchingCheckForms: the settings of the new checks are checked.
func TestSwitchingCheckForms(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c, _ := e.setupAdmin("192.168.1.10")
	dev, _ := e.st.CreateDevice(ctx, store.DeviceInput{Name: "sw", Address: "10.0.0.2", Kind: "switch"})
	path := "/devices/" + itoa64(dev) + "/checks"
	for _, bad := range [][]string{
		{"type", "port_security", "vendor", "cisco", "user", "u", "secret", "p"},
		{"type", "port_security", "vendor", "aoscx", "secret", "p"},
		{"type", "wireless", "vendor", "meraki", "user", "u"},
	} {
		if r := c.post(path, bad...); r.code != http.StatusBadRequest {
			t.Errorf("%v accepted: %d", bad, r.code)
		}
	}
	for _, good := range [][]string{
		{"type", "port_security", "vendor", "aoscx", "user", "monitor", "secret", "p", "insecure", "1"},
		{"type", "port_security", "vendor", "fortigate", "user", "ignored", "secret", "token"},
		{"type", "wireless", "vendor", "unifi", "user", "monitor", "secret", "p"},
		{"type", "wireless", "vendor", "capsman", "user", "monitor", "secret", "p"},
		{"type", "ntp"},
		{"type", "snmp_stp"},
	} {
		if r := c.post(path, good...); r.code != http.StatusSeeOther {
			t.Errorf("%v refused: %d %s", good, r.code, r.body)
		}
	}
	cs, _ := e.st.DeviceChecks(ctx, dev)
	byName := map[string]*store.Check{}
	for _, x := range cs {
		byName[x.Name] = x
	}
	if x := byName["Port security FortiSwitch"]; x == nil || x.Params.User != "" || x.Params.Port != 443 || !x.Params.TLS || x.Params.Secret == "token" {
		t.Errorf("FortiGate check %+v", x)
	}
	if x := byName["UniFi access points"]; x == nil || x.Params.Port != 8443 {
		t.Errorf("UniFi check %+v", x)
	}
	if x := byName["CAPsMAN access points"]; x == nil || x.Params.Port != 80 || x.Params.TLS {
		t.Errorf("CAPsMAN check %+v", x)
	}
	if x := byName["NTP"]; x == nil || x.Params.Port != 123 {
		t.Errorf("NTP check %+v", x)
	}
	if x := byName["Spanning tree"]; x == nil || len(x.Series) != 3 {
		t.Errorf("spanning tree check %+v", x)
	}
	if b := c.get("/devices/" + itoa64(dev)).body; !strings.Contains(b, `data-when="port_security"`) || !strings.Contains(b, "Fortinet FortiGate (FortiSwitch)") {
		t.Error("the add form lacks the port security part")
	}
}

// TestDiscoverAddsEveryKind: every proposal of SNMP discovery can be added
// from its page (also clock, spanning tree, port security, wireless
// controller, and the older printer / UPS / OID kinds).
func TestDiscoverAddsEveryKind(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c, _ := e.setupAdmin("192.168.1.10")
	agent, err := snmp.NewTestAgent("pub")
	if err != nil {
		t.Fatal(err)
	}
	defer agent.Close()
	snmpmon.LoadTestDevice(agent)
	snmpmon.LoadTestSwitch(agent)
	// a MikroTik gauge, offered as an OID check with its unit
	agent.Set(snmp.Variable{OID: snmp.MustOID("1.3.6.1.4.1.14988.1.1.3.100.1.2.17"), Kind: snmp.KindOctetString, Bytes: []byte("cpu-temperature")})
	agent.Set(snmp.Variable{OID: snmp.MustOID("1.3.6.1.4.1.14988.1.1.3.100.1.3.17"), Kind: snmp.KindInteger, Int: 45})
	agent.Set(snmp.Variable{OID: snmp.MustOID("1.3.6.1.4.1.14988.1.1.3.100.1.4.17"), Kind: snmp.KindInteger, Int: 1})
	c.post("/settings/snmp", "name", "P", "version", "2", "port", strconv.Itoa(int(agent.Addr().Port())), "community", "pub")
	c.post("/devices/new", "name", "sw", "address", "127.0.0.1", "snmp", "1")
	ds, _ := e.st.Devices(ctx, store.DeviceFilter{})
	var dev int64
	for _, d := range ds {
		if d.Name == "sw" {
			dev = d.ID
		}
	}
	page := c.get("/devices/" + itoa64(dev) + "/discover").body
	keys := regexp.MustCompile(`name="add" value="([^"]+)"`).FindAllStringSubmatch(page, -1)
	kv := []string{"interval", "60"}
	for _, k := range keys {
		kv = append(kv, "add", html.UnescapeString(k[1]))
	}
	if r := c.post("/devices/"+itoa64(dev)+"/discover", kv...); r.code != http.StatusSeeOther {
		t.Fatalf("save: %d", r.code)
	}
	cs, _ := e.st.DeviceChecks(ctx, dev)
	got := map[string]*store.Check{}
	for _, x := range cs {
		got[x.Type] = x
	}
	for _, typ := range []string{store.CheckSNMP, store.CheckSNMPCPU, store.CheckSNMPIf, store.CheckSNMPStor, store.CheckSNMPOID, store.CheckSNMPClock, store.CheckSNMPSTP, store.CheckSNMPPortSec, store.CheckSNMPWLC} {
		if got[typ] == nil {
			t.Errorf("discovery did not add %s (%d keys)", typ, len(keys))
		}
	}
	if x := got[store.CheckSNMPOID]; x == nil || x.Params.OID != "1.3.6.1.4.1.14988.1.1.3.100.1.3.17" || x.Params.Unit != "°C" {
		t.Errorf("OID check %+v", x)
	}
	// saving again adds nothing twice
	c.post("/devices/"+itoa64(dev)+"/discover", kv...)
	if cs2, _ := e.st.DeviceChecks(ctx, dev); len(cs2) != len(cs) {
		t.Errorf("%d checks after a second save, %d before", len(cs2), len(cs))
	}
	// a forged key of another kind is refused
	before := len(cs)
	c.post("/devices/"+itoa64(dev)+"/discover", "add", "p:"+base64.RawURLEncoding.EncodeToString([]byte(`{"t":"http","p":{"url":"http://x/"}}`)))
	if cs3, _ := e.st.DeviceChecks(ctx, dev); len(cs3) != before {
		t.Error("a non-SNMP check was added from the discovery form")
	}
}

func devName(t *testing.T, e *env, id int64) string {
	t.Helper()
	d, err := e.st.DeviceByID(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return d.Name
}
