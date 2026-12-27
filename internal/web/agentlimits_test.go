package web_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/max-zit/watchzit/internal/agent"
	"github.com/max-zit/watchzit/internal/poller"
	"github.com/max-zit/watchzit/internal/proto"
	"github.com/max-zit/watchzit/internal/store"
)

// rawAgent speaks the agent protocol without the agent's own limits.
type rawAgent struct {
	t    *testing.T
	url  string
	hc   *http.Client
	cert *x509.Certificate
	dev  int64
}

func agentCert(t *testing.T) (*x509.Certificate, tls.Certificate) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

func newRawAgent(t *testing.T, e *env, url string, addrs ...string) *rawAgent {
	t.Helper()
	leaf, cert := agentCert(t)
	h := &rawAgent{t: t, url: url, cert: leaf, hc: &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, Certificates: []tls.Certificate{cert}}}}}
	_, tok, err := e.st.CreateEnrollToken(context.Background(), "x", 0, 1, 1, "admin")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(proto.EnrollRequest{Protocol: proto.Version, Token: tok, Hostname: "pc", OS: "linux", AgentVersion: "1.13.0", Addresses: addrs})
	r, err := h.hc.Post(url+proto.PathEnroll, "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	var er proto.EnrollResponse
	_ = json.NewDecoder(r.Body).Decode(&er)
	if er.DeviceID == 0 {
		t.Fatalf("enroll: %d", r.StatusCode)
	}
	h.dev = er.DeviceID
	return h
}

func (h *rawAgent) dial() *websocket.Conn {
	h.t.Helper()
	ws, _, err := websocket.Dial(context.Background(), h.url+proto.PathConnect, &websocket.DialOptions{HTTPClient: h.hc, CompressionMode: websocket.CompressionContextTakeover})
	if err != nil {
		h.t.Fatal(err)
	}
	ws.SetReadLimit(-1)
	h.t.Cleanup(func() { _ = ws.CloseNow() })
	return ws
}

// hello connects and returns what the console gives it to collect.
func (h *rawAgent) hello() (*websocket.Conn, string) {
	h.t.Helper()
	ws := h.dial()
	h.send(ws, proto.TypeHello, proto.Hello{Protocol: proto.Version, AgentVersion: "1.13.0"})
	cfg, err := readType(ws, proto.TypeCollectorConfig)
	if err != nil {
		h.t.Fatal(err)
	}
	return ws, string(cfg)
}

func (h *rawAgent) send(ws *websocket.Conn, typ string, v any) {
	h.t.Helper()
	raw, _ := json.Marshal(v)
	b, _ := json.Marshal(proto.Envelope{Type: typ, Data: raw})
	ctx, c := context.WithTimeout(context.Background(), 60*time.Second)
	defer c()
	if err := ws.Write(ctx, websocket.MessageText, b); err != nil {
		h.t.Fatal(err)
	}
}

func readType(ws *websocket.Conn, typ string) (json.RawMessage, error) {
	ctx, c := context.WithTimeout(context.Background(), 20*time.Second)
	defer c()
	for {
		_, b, err := ws.Read(ctx)
		if err != nil {
			return nil, err
		}
		var env proto.Envelope
		_ = json.Unmarshal(b, &env)
		if env.Type == typ {
			return env.Data, nil
		}
	}
}

// site is a collector with one device and one check of it.
func (e *env) site(h *rawAgent) (check int64) {
	e.t.Helper()
	ctx := context.Background()
	if err := e.st.SetCollector(ctx, h.dev, true); err != nil {
		e.t.Fatal(err)
	}
	dev, err := e.st.CreateDevice(ctx, store.DeviceInput{Name: "site", Address: "10.1.1.1", Kind: "switch"})
	if err != nil {
		e.t.Fatal(err)
	}
	if check, err = e.st.CreateCheck(ctx, dev, store.CheckInput{Type: store.CheckTCP, Params: store.CheckParams{Port: 22}, IntervalS: 60}); err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.st.SetDeviceCollector(ctx, []int64{dev}, h.dev); err != nil {
		e.t.Fatal(err)
	}
	return check
}

// A computer that names the address of a monitored device gets neither the
// address nor the messages from it; one with an address of its own does.
func TestNewAgentKeepsRoutersMessages(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	router, err := e.st.CreateDevice(ctx, store.DeviceInput{Name: "core-router", Address: "10.9.8.7", Kind: "router"})
	if err != nil {
		t.Fatal(err)
	}
	url, _ := agentServer(t, e)
	h := newRawAgent(t, e, url, "::ffff:10.9.8.7")
	if d, _ := e.st.DeviceByID(ctx, h.dev); d.Address != "127.0.0.1" {
		t.Fatalf("address %q", d.Address)
	}
	if d, _ := e.st.DeviceByID(ctx, newRawAgent(t, e, url, "10.9.8.7", "10.9.8.8").dev); d.Address != "10.9.8.8" {
		t.Fatalf("free address: %q", d.Address)
	}
	// two devices with one address (another site): the console's own one, in
	// whatever order the rows are
	if _, err := e.st.Pool().Exec(ctx, `UPDATE devices SET address='::ffff:10.9.8.7' WHERE id=$1`, h.dev); err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{router, h.dev, router} {
		if _, err := e.st.Pool().Exec(ctx, `UPDATE devices SET status=status WHERE id=$1`, id); err != nil {
			t.Fatal(err)
		}
		m, err := e.st.DeviceAddresses(ctx)
		if err != nil || m[netip.MustParseAddr("10.9.8.7")] != router {
			t.Fatalf("messages of the router go to %d (%v)", m[netip.MustParseAddr("10.9.8.7")], err)
		}
	}
}

// Inventories over the limit are left out, also over new channels, and the
// texts of one are cut.
func TestInventoryLimits(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	url, _ := agentServer(t, e)
	h := newRawAgent(t, e, url)
	for i := range 4 {
		ws, _ := h.hello()
		for j := range 5 {
			h.send(ws, proto.TypeInventory, proto.Inventory{Hostname: "n" + itoa64(int64(i*5+j)), CPUModel: strings.Repeat("ž", 1<<19), Services: []proto.ServiceInfo{{Name: strings.Repeat("s", 1<<19)}}})
		}
		h.send(ws, proto.TypeHello, proto.Hello{Protocol: proto.Version, AgentVersion: "1.13.0"})
		if _, err := readType(ws, proto.TypeWelcome); err != nil {
			t.Fatal(err)
		}
	}
	a, err := e.st.DeviceAgent(ctx, h.dev)
	if err != nil || a.Inventory.Hostname != "n4" {
		t.Fatalf("kept the inventory %q (%v)", a.Inventory.Hostname, err)
	}
	if n := len(a.Inventory.CPUModel); n == 0 || n > 256 || len(a.Inventory.Services[0].Name) != 256 {
		t.Fatalf("texts of %d and %d bytes", n, len(a.Inventory.Services[0].Name))
	}
}

// The channel of an agent removed while it connected is closed by the next
// sweep, and a removed agent gets none.
func TestRemovedAgentLosesChannel(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	url, _ := agentServer(t, e)
	h := newRawAgent(t, e, url)
	ws, _ := h.hello()
	e.srv.SweepAgents(ctx)
	h.send(ws, proto.TypeHello, proto.Hello{Protocol: proto.Version, AgentVersion: "1.13.0"})
	if _, err := readType(ws, proto.TypeWelcome); err != nil {
		t.Fatal("an agent that is still there lost its channel: ", err)
	}
	// removed without anyone closing the channel, as when it was not open yet
	if err := e.st.ForgetAgent(ctx, h.dev); err != nil {
		t.Fatal(err)
	}
	e.srv.SweepAgents(ctx)
	if _, err := readType(ws, "none"); websocket.CloseStatus(err) != websocket.StatusPolicyViolation {
		t.Fatalf("the channel is still open: %v", err)
	}
	if _, _, err := websocket.Dial(ctx, url+proto.PathConnect, &websocket.DialOptions{HTTPClient: h.hc}); err == nil {
		t.Fatal("a removed agent connected")
	}
}

// Of a flood of results for one check only those a check could really have
// are taken; the results of a day come through as they are.
func TestCollectorResultLimits(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	url, _ := agentServer(t, e)
	h := newRawAgent(t, e, url)
	chk := e.site(h)
	var seen []string
	take := func(gap time.Duration, n int, from time.Time) int {
		t.Helper()
		rr := &poller.RemoteResults{Now: e.now}
		for i := range n {
			st := []string{"up", "down"}[i%2]
			rr.Results = append(rr.Results, poller.RemoteResult{Result: store.CheckResult{CheckID: chk, At: from.Add(time.Duration(i) * gap), Status: st, Text: st}})
		}
		before := len(seen)
		if err := e.srv.CollectorResultsSeen(ctx, h.dev, rr, func(c []store.StatusChange) {
			for _, x := range c {
				seen = append(seen, x.To)
			}
		}); err != nil {
			t.Fatal(err)
		}
		return len(seen) - before
	}
	if n := take(time.Millisecond, 3000, e.now.Add(-24*time.Hour)); n > 3 {
		t.Fatalf("%d changes of one check in three seconds", n)
	}
	if n := take(10*time.Second, 500, e.now.Add(-20*time.Hour)); n < 499 {
		t.Fatalf("only %d of 500 queued results taken", n)
	}
}

// A connected collector that sends no results: its checks are unknown after
// some intervals, but not while it still sends the ones of an outage.
func TestSilentCollector(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	url, _ := agentServer(t, e)
	h := newRawAgent(t, e, url)
	chk := e.site(h)
	ws, _ := h.hello()
	seq := int64(0)
	result := func(at time.Time) {
		t.Helper()
		seq++
		h.send(ws, proto.TypeCollectorResults, poller.RemoteResults{Seq: seq, Now: e.now, Results: []poller.RemoteResult{{Result: store.CheckResult{CheckID: chk, At: at, Status: "up", Text: "open"}}}})
		if _, err := readType(ws, proto.TypeCollectorAck); err != nil {
			t.Fatal(err)
		}
	}
	status := func(want, text string) {
		t.Helper()
		e.srv.SweepCollectors(ctx)
		if c, _ := e.st.CheckByID(ctx, chk); c.Status != want || c.LastText != text {
			t.Fatalf("check is %s (%s), want %s", c.Status, c.LastText, want)
		}
	}
	result(e.now)
	e.now = e.now.Add(4 * time.Minute)
	status("up", "open")
	e.now = e.now.Add(2 * time.Minute)
	status("unknown", "the remote collector sends no results")
	e.now = e.now.Add(time.Hour)
	result(e.now.Add(-40 * time.Minute)) // of an outage: more is coming
	status("up", "open")
	result(e.now)
	status("up", "open")
}

// Results the database did not take are not acknowledged by a later batch:
// the channel ends, so the collector sends them again.
func TestResultsNotStoredCloseChannel(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	url, _ := agentServer(t, e)
	h := newRawAgent(t, e, url)
	chk := e.site(h)
	ws, _ := h.hello()
	if _, err := e.st.Pool().Exec(ctx, `ALTER TABLE checks RENAME COLUMN last_run TO away`); err != nil {
		t.Fatal(err)
	}
	batch := func(seq int64) poller.RemoteResults {
		return poller.RemoteResults{Seq: seq, Now: e.now, Results: []poller.RemoteResult{{Result: store.CheckResult{CheckID: chk, At: e.now.Add(time.Duration(seq) * time.Minute / 60), Status: "up", Text: "open"}}}}
	}
	h.send(ws, proto.TypeCollectorResults, batch(1))
	h.send(ws, proto.TypeCollectorResults, batch(2))
	if _, err := readType(ws, proto.TypeCollectorAck); websocket.CloseStatus(err) != websocket.StatusTryAgainLater {
		t.Fatalf("after results that were not stored: %v", err)
	}
	if _, err := e.st.Pool().Exec(ctx, `ALTER TABLE checks RENAME COLUMN away TO last_run`); err != nil {
		t.Fatal(err)
	}
	ws, _ = h.hello()
	h.send(ws, proto.TypeCollectorResults, batch(1))
	if b, err := readType(ws, proto.TypeCollectorAck); err != nil || !strings.Contains(string(b), "1") {
		t.Fatalf("sent again: %s %v", b, err)
	}
	if c, _ := e.st.CheckByID(ctx, chk); c.Status != "up" {
		t.Fatalf("check is %s", c.Status)
	}
}

// A scan over a remote collector takes only the SNMP profiles of its own
// devices along, or those an administrator chose for the range.
func TestScanProfilesOfCollector(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c, _ := e.setupAdmin("192.168.1.10")
	url, _ := agentServer(t, e)
	h := newRawAgent(t, e, url)
	e.site(h)
	prof := func(name string) int64 {
		id, err := e.st.CreateSNMPProfile(ctx, store.SNMPProfileInput{Name: name, Version: 2, Port: 161, Community: name + "-secret"})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	own, hq, third := prof("branch"), prof("headquarters"), prof("other site")
	if _, err := e.st.Pool().Exec(ctx, `UPDATE devices SET snmp_profile_id=$1 WHERE collector_id=$2`, own, h.dev); err != nil {
		t.Fatal(err)
	}
	ws, _ := h.hello()
	job := func(want ...string) {
		t.Helper()
		b, err := readType(ws, proto.TypeCollectorJob)
		if err != nil {
			t.Fatal(err)
		}
		var j poller.RemoteJob
		_ = json.Unmarshal(b, &j)
		h.send(ws, proto.TypeCollectorJobDone, poller.RemoteJobResult{ID: j.ID})
		for _, n := range []string{"branch", "headquarters", "other site"} {
			has, should := strings.Contains(string(b), n+"-secret"), strings.Contains(strings.Join(want, "|"), n)
			if has != should {
				t.Fatalf("the scan carries the password of %s: %v", n, has)
			}
		}
	}
	c.post("/discovery/ranges", "cidr", "10.1.1.0/30", "every", "", "collector", itoa64(h.dev), "now", "1")
	job("branch")
	rs, _ := e.st.DiscoveryRanges(ctx)
	if len(rs) != 1 {
		t.Fatalf("ranges %+v", rs)
	}
	path := "/discovery/ranges/" + itoa64(rs[0].ID)
	if b := c.get("/discovery").body; !strings.Contains(b, "SNMP: branch<") {
		t.Fatal("the page does not say what the scan tries")
	}
	if r := signInOperator(t, e, c).post(path, "do", "snmp", "snmp", itoa64(hq)); r.code != http.StatusForbidden {
		t.Fatalf("an operator chose SNMP profiles: %d", r.code)
	}
	c.post(path, "do", "snmp", "snmp", itoa64(hq), "snmp", itoa64(third))
	if b := c.get("/discovery").body; !strings.Contains(b, "SNMP: headquarters, other site<") {
		t.Fatal("the choice is not on the page")
	}
	waitFor(t, "the end of the first scan", func() bool { return !strings.Contains(c.get("/discovery").body, "scanning…") })
	c.post(path, "do", "scan")
	job("headquarters", "other site")
}

// Refused enrollment codes neither block the sign-in of people behind the
// same address nor are tried for ever.
func TestRefusedEnrollmentCode(t *testing.T) {
	agent.ProtectDir = func(string) error { return nil }
	e := newEnv(t)
	ctx := context.Background()
	e.setupAdmin("192.168.1.10")
	leaf, _ := agentCert(t)
	enroll := func(ip, token string) int {
		b, _ := json.Marshal(proto.EnrollRequest{Protocol: proto.Version, Token: token, Hostname: "pc", OS: "linux"})
		r := httptest.NewRequest(http.MethodPost, proto.PathEnroll, bytes.NewReader(b))
		r.RemoteAddr = ip + ":50000"
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}
		w := httptest.NewRecorder()
		e.srv.AgentHandler().ServeHTTP(w, r)
		return w.Code
	}
	const office = "192.168.1.44"
	for i := range 30 {
		if code := enroll(office, "wzet_old"); code != http.StatusForbidden {
			t.Fatalf("try %d: %d", i+1, code)
		}
	}
	if code := enroll(office, "wzet_old"); code != http.StatusTooManyRequests {
		t.Fatalf("no limit: %d", code)
	}
	if r := e.client(office).post("/login", "username", "admin", "password", "admin password 123"); r.code != http.StatusSeeOther {
		t.Fatalf("sign-in from the address of the computers: %d", r.code)
	}
	_, tok, err := e.st.CreateEnrollToken(ctx, "x", 0, 1, 1, "admin")
	if err != nil {
		t.Fatal(err)
	}
	e.now = e.now.Add(61 * time.Second)
	if code := enroll(office, tok); code != http.StatusOK {
		t.Fatalf("a good code a minute later: %d", code)
	}

	url, fp := agentServer(t, e)
	pend := func(fp string) (string, error) {
		dir := t.TempDir()
		if err := agent.SavePending(dir, agent.EnrollData{Server: url, Fingerprint: fp, Token: "wzet_old"}); err != nil {
			t.Fatal(err)
		}
		_, ok, err := agent.EnrollPending(ctx, dir)
		if !ok || err == nil {
			t.Fatalf("pending: %v %v", ok, err)
		}
		return dir, err
	}
	dir, err := pend(fp)
	var refused *agent.RefusedError
	if _, ok := agent.LoadPending(dir); ok || !errors.As(err, &refused) {
		t.Fatalf("a refused code is kept (%v)", err)
	}
	// another certificate in between (a hotel network) says nothing about it
	dir, _ = pend(strings.Repeat("ab", 32))
	if _, ok := agent.LoadPending(dir); !ok {
		t.Fatal("the code is gone although the server never saw it")
	}
}

// A network drive that stopped answering is down, with its last size kept.
func TestDeadNetworkDriveIsDown(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	dev, err := e.st.CreateDevice(ctx, store.DeviceInput{Name: "files", Address: "10.0.0.5", Kind: "server"})
	if err != nil {
		t.Fatal(err)
	}
	report := func(ds ...proto.Disk) map[string]*store.Check {
		t.Helper()
		if err := e.srv.AgentReportForTest(ctx, dev, &proto.Report{Time: e.now, MemTotal: 1 << 30, Disks: ds}); err != nil {
			t.Fatal(err)
		}
		cs, _ := e.st.DeviceChecks(ctx, dev)
		out := map[string]*store.Check{}
		for _, c := range cs {
			if c.Type == store.CheckAgentDisk {
				out[c.Name] = c
			}
		}
		return out
	}
	report(proto.Disk{Mount: "/mnt/nas", FS: "nfs4", Total: 100 << 30, Used: 50 << 30})
	e.now = e.now.Add(time.Minute)
	got := report(proto.Disk{Mount: "/mnt/nas", FS: "nfs4", NoAnswer: true}, proto.Disk{Mount: "/mnt/never", FS: "nfs4", NoAnswer: true})
	if len(got) != 1 || got["/mnt/nas"].Status != store.StatusDown {
		t.Fatalf("checks %+v", got["/mnt/nas"])
	}
	var used float64
	if err := e.st.Pool().QueryRow(ctx, `SELECT (last_values->>'used_pct')::float8 FROM checks WHERE id=$1`, got["/mnt/nas"].ID).Scan(&used); err != nil || used != 50 {
		t.Fatalf("last size %v %v", used, err)
	}
}
