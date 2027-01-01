package web_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/max-zit/watchzit/internal/poller"
	"github.com/max-zit/watchzit/internal/snmp"
	"github.com/max-zit/watchzit/internal/snmpmon"
	"github.com/max-zit/watchzit/internal/store"
)

type pageItem struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	Vendor   string `json:"vendor"`
	Model    string `json:"model"`
	Serial   string `json:"serial"`
	Firmware *struct {
		Version         string  `json:"version"`
		Latest          *string `json:"latest"`
		LatestCheckedAt *string `json:"latest_checked_at"`
		Source          *string `json:"source"`
	} `json:"firmware"`
	Units []struct {
		Serial string `json:"serial"`
	} `json:"units"`
	Supplies []struct {
		Name     string `json:"name"`
		LevelPct *int   `json:"level_pct"`
	} `json:"supplies"`
}

type devicePage struct {
	Devices    []pageItem `json:"devices"`
	NextCursor *string    `json:"next_cursor"`
	AsOf       string     `json:"as_of"`
}

// token makes an API token for a new user of the role.
func (e *env) token(role string) string {
	e.t.Helper()
	ctx := context.Background()
	u, err := e.st.UpsertDirectoryUser(ctx, store.DirectoryUser{Source: store.SourceLDAP, Username: "api-" + role, Role: role})
	if err != nil {
		e.t.Fatal(err)
	}
	_, tok, err := e.st.CreateAPIToken(ctx, u.ID, "API "+role, role, 30)
	if err != nil {
		e.t.Fatal(err)
	}
	return tok
}

func (e *env) page(tok, query string) devicePage {
	e.t.Helper()
	r := e.api(tok, "GET", "/api/v1/devices?"+query, "")
	var p devicePage
	if r.code != http.StatusOK || json.Unmarshal([]byte(r.body), &p) != nil {
		e.t.Fatalf("%s: %d %s", query, r.code, r.body)
	}
	return p
}

func (e *env) device(name string, in store.DeviceInput) int64 {
	e.t.Helper()
	in.Name = name
	if in.Address == "" {
		in.Address = "10.0.0.1"
	}
	id, err := e.st.CreateDevice(context.Background(), in)
	if err != nil {
		e.t.Fatal(err)
	}
	return id
}

// TestAPIDevicePages: every device comes exactly once although devices are
// added, changed, renamed and deleted between the pages; without a cursor
// the list is what it always was.
func TestAPIDevicePages(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	tok := e.token("viewer")
	want := map[int64]bool{}
	var ids []int64
	for i := range 25 {
		id := e.device(fmt.Sprintf("dev-%02d", 25-i), store.DeviceInput{})
		ids = append(ids, id)
		want[id] = true
	}

	// the old answer: an array, worst status first, then by name, with the
	// same fields as before
	r := e.api(tok, "GET", "/api/v1/devices", "")
	var old []map[string]any
	if json.Unmarshal([]byte(r.body), &old) != nil || len(old) != 25 || old[0]["name"] != "dev-01" {
		t.Fatalf("list without a cursor: %.200s", r.body)
	}
	first := fmt.Sprintf(`[{"id":%d,"name":"dev-01","address":"10.0.0.1","kind":"other","status":"unknown","status_since":"2026-10-27T10:00:00Z","checks":0,"checks_down":0},`, ids[24])
	if got := strings.ReplaceAll(r.body, `+01:00"`, `Z"`); len(old[0]) != 8 || (!strings.HasPrefix(got, first) && !strings.HasPrefix(got, strings.Replace(first, "T10:", "T11:", 1))) {
		t.Fatalf("fields without a cursor: %.300s", r.body)
	}
	if r2 := e.api(tok, "GET", "/api/v1/devices?limit=3", ""); r2.body != r.body {
		t.Fatal("limit alone changed the old answer")
	}

	got := map[int64]int{}
	q, asOf := "cursor=&limit=4", ""
	for n := 0; ; n++ {
		p := e.page(tok, q)
		if asOf == "" {
			asOf = p.AsOf
		}
		if p.AsOf != asOf {
			t.Fatalf("as_of moved: %s %s", asOf, p.AsOf)
		}
		for _, d := range p.Devices {
			got[d.ID]++
		}
		switch n {
		case 0: // rename one already sent and one to come; delete one of each
			_, _ = e.st.Pool().Exec(ctx, `UPDATE devices SET name='zz' WHERE id=$1`, ids[0])
			_, _ = e.st.Pool().Exec(ctx, `UPDATE devices SET name='aa', status='down' WHERE id=$1`, ids[20])
			_, _ = e.st.DeleteDevice(ctx, ids[1])
			_, _ = e.st.DeleteDevice(ctx, ids[19])
			delete(want, ids[19])
		case 2:
			want[e.device("new", store.DeviceInput{})] = true
			_, _ = e.st.DeleteDevice(ctx, ids[11]) // the last one of the page before
		}
		if p.NextCursor == nil {
			break
		}
		if n > 20 {
			t.Fatal("no end")
		}
		q = "limit=4&cursor=" + url.QueryEscape(*p.NextCursor)
	}
	for id := range want {
		if got[id] != 1 {
			t.Errorf("device %d sent %d times", id, got[id])
		}
	}
	if len(got) != len(want) {
		t.Errorf("%d devices, want %d", len(got), len(want))
	}
	// an exact last page has no cursor; filters work
	if p := e.page(tok, "cursor=&limit=500&q=zz"); len(p.Devices) != 1 || p.NextCursor != nil {
		t.Fatalf("%+v", p)
	}
	for _, bad := range []string{"cursor=x", "cursor=MTo", "cursor=MTotNToz", "cursor=&limit=0", "cursor=&limit=501", "cursor=&limit=x", "changed_since=yesterday", "cursor=" + strings.Repeat("A", 4000)} {
		if r := e.api(tok, "GET", "/api/v1/devices?"+bad, ""); r.code != http.StatusBadRequest {
			t.Errorf("%.40s: %d", bad, r.code)
		}
	}
}

// TestAPIChangedSince: what counts as a change of a device and what does not.
func TestAPIChangedSince(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	tok := e.token("viewer")
	g, err := e.st.CreateGroup(ctx, "Site A", "")
	if err != nil {
		t.Fatal(err)
	}
	a := e.device("a", store.DeviceInput{GroupID: g})
	b := e.device("b", store.DeviceInput{Parent: a})
	c := e.device("c", store.DeviceInput{})
	// changed reports which devices a client sees after do
	changed := func(do func()) string {
		t.Helper()
		time.Sleep(2 * time.Millisecond)
		now, err := e.st.DBTime(ctx)
		if err != nil {
			t.Fatal(err)
		}
		do()
		s := ""
		for _, d := range e.page(tok, "changed_since="+url.QueryEscape(now.Format(time.RFC3339Nano))).Devices {
			s += d.Name
		}
		return s
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	facts := store.Facts{SysObjectID: "1.3", Vendor: "Cisco", Model: "M", Serial: "S1", Firmware: "1", InventoryRead: true, Updated: e.now}
	for _, x := range []struct {
		what string
		do   func()
		want string
	}{
		{"nothing", func() {}, ""},
		{"rename", func() { must(e.st.UpdateDevice(ctx, c, store.DeviceInput{Name: "c", Address: "10.0.0.9"})) }, "c"},
		{"the same form again", func() { must(e.st.UpdateDevice(ctx, c, store.DeviceInput{Name: "c", Address: "10.0.0.9"})) }, ""},
		{"kind", func() { _, err := e.st.BulkUpdate(ctx, []int64{b}, "kind", 0, "switch"); must(err) }, "b"},
		{"group renamed", func() { must(e.st.UpdateGroup(ctx, g, "Site B", "")) }, "a"},
		{"group notes", func() { must(e.st.UpdateGroup(ctx, g, "Site B", "notes")) }, ""},
		{"group deleted", func() { _, err := e.st.DeleteGroup(ctx, g); must(err) }, "a"},
		{"inventory", func() { must(e.st.SetFacts(ctx, a, facts)) }, "a"},
		{"inventory read again", func() {
			f := facts
			f.Updated = e.now.Add(time.Hour)
			f.SysDescr = "other"
			must(e.st.SetFacts(ctx, a, f))
		}, ""},
		{"inventory not readable", func() { must(e.st.SetFacts(ctx, a, store.Facts{SysObjectID: "1.3", Vendor: "Cisco"})) }, ""},
		{"new firmware", func() { f := facts; f.Firmware = "2"; must(e.st.SetFacts(ctx, a, f)) }, "a"},
		{"status", func() { _, err := e.st.Pool().Exec(ctx, `UPDATE devices SET status='down'`); must(err) }, ""},
		{"parent deleted", func() { _, err := e.st.DeleteDevice(ctx, a); must(err) }, "b"},
		{"new device", func() { e.device("n", store.DeviceInput{}) }, "n"},
	} {
		if got := changed(x.do); got != x.want {
			t.Errorf("%s: changed %q, want %q", x.what, got, x.want)
		}
	}
	// as_of of one listing used for the next finds what happened since
	p := e.page(tok, "cursor=")
	must(e.st.UpdateDevice(ctx, c, store.DeviceInput{Name: "c2", Address: "10.0.0.9"}))
	found := false
	for _, d := range e.page(tok, "changed_since="+url.QueryEscape(p.AsOf)).Devices {
		found = found || d.Name == "c2"
	}
	if !found {
		t.Fatal("a change after as_of was missed")
	}
}

// TestAPIInventory: SNMP discovery and a remote collector fill in what a
// device is; hostile texts come out clean; the device page shows it; the
// levels of a printer come from its supply checks.
func TestAPIInventory(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c, _ := e.setupAdmin("192.168.1.10")
	tok := e.token("viewer")
	agent, err := snmp.NewTestAgent("pub")
	if err != nil {
		t.Fatal(err)
	}
	defer agent.Close()
	snmpmon.LoadTestDevice(agent)
	text := func(oid, s string) {
		agent.Set(snmp.Variable{OID: snmp.MustOID(oid), Kind: snmp.KindOctetString, Bytes: []byte(s)})
	}
	text("1.3.6.1.4.1.14988.1.1.4.4.0", "7.16.1")
	text("1.3.6.1.4.1.14988.1.1.7.3.0", "HC1\x00\x1b[31m\xff\r\n<b>\u202e"+strings.Repeat("9", 500))
	port := strconv.Itoa(int(agent.Addr().Port()))
	c.post("/settings/snmp", "name", "Lab", "version", "2", "port", port, "community", "pub")
	c.post("/devices/new", "name", "router", "address", "127.0.0.1", "kind", "router", "snmp", "1")
	if r := c.get("/devices/1/discover"); r.code != http.StatusOK {
		t.Fatalf("discover: %d", r.code)
	}
	p := e.page(tok, "cursor=")
	if len(p.Devices) != 1 {
		t.Fatalf("%+v", p)
	}
	d := p.Devices[0]
	if d.Vendor != "MikroTik" || d.Model != "test" || d.Firmware == nil || d.Firmware.Version != "7.16.1" {
		t.Fatalf("%+v", d)
	}
	if !utf8.ValidString(d.Serial) || utf8.RuneCountInString(d.Serial) > 100 || strings.IndexFunc(d.Serial, func(r rune) bool { return unicode.IsControl(r) || r == '\u202e' }) >= 0 || !strings.HasPrefix(d.Serial, "HC1[31m <b>99") {
		t.Fatalf("serial %q", d.Serial)
	}
	var one pageItem
	if r := e.api(tok, "GET", "/api/v1/devices/1", ""); json.Unmarshal([]byte(r.body), &one) != nil || one.Serial != d.Serial || !strings.Contains(r.body, `"check_list"`) {
		t.Fatalf("%s", r.body)
	}
	for _, want := range []string{"Serial number", "7.16.1", "&lt;b&gt;99"} {
		if !strings.Contains(c.get("/devices/1").body, want) {
			t.Fatalf("device page lacks %q", want)
		}
	}

	// the same reading through a remote collector
	prof, _ := e.st.SNMPProfileByID(ctx, 1)
	cfg, _ := e.st.SNMPConfig(prof)
	res := poller.RunJob(ctx, poller.RemoteJob{ID: "1", Kind: poller.JobRead, Address: "127.0.0.1", Profile: 1,
		SNMP: map[int64]poller.RemoteSNMP{1: {Port: prof.Port, Config: cfg}}})
	raw, _ := json.Marshal(res) // over the wire
	var back poller.RemoteJobResult
	if err := json.Unmarshal(raw, &back); err != nil || back.Read == nil {
		t.Fatalf("collector: %v %s", err, res.Error)
	}
	far := e.device("far", store.DeviceInput{})
	if err := e.st.SetFacts(ctx, far, back.Read.Facts); err != nil {
		t.Fatal(err)
	}
	inv, err := e.st.Inventories(ctx, []int64{far})
	if err != nil || inv[far].Firmware != "7.16.1" || inv[far].Serial != d.Serial {
		t.Fatalf("collector: %v %+v", err, inv[far])
	}

	// inventory_at is when it was read, not the last refresh
	read := e.now
	at := func() (inv, updated time.Time) {
		t.Helper()
		x, err := e.st.Inventories(ctx, []int64{far})
		if err != nil || x[far].Read == nil || x[far].Firmware != "7.16.1" {
			t.Fatalf("%v %+v", err, x[far])
		}
		f, _ := e.st.DeviceFacts(ctx, far)
		return x[far].Read.UTC(), f.Updated.UTC()
	}
	g := back.Read.Facts
	g.Updated = read
	g.InventoryAt = read.Add(-time.Hour) // a collector's clock does not count
	if err := e.st.SetFacts(ctx, far, g); err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		if i > 0 {
			slow := store.Facts{SysObjectID: g.SysObjectID, SysName: g.SysName, Vendor: g.Vendor, Updated: read.Add(time.Duration(i) * time.Hour)}
			if err := e.st.SetFacts(ctx, far, slow); err != nil {
				t.Fatal(err)
			}
		}
		if inv, updated := at(); !inv.Equal(read) || !updated.Equal(read.Add(time.Duration(i)*time.Hour)) {
			t.Fatalf("refresh %d: inventory of %s, refreshed %s", i, inv, updated)
		}
	}

	// a stack and a printer
	sw := e.device("stack", store.DeviceInput{})
	_ = e.st.SetFacts(ctx, sw, store.Facts{Vendor: "Cisco", Model: "A", Serial: "1", InventoryRead: true, Units: []store.Unit{{Model: "A", Serial: "1"}, {Model: "B", Serial: "2"}}})
	pr := e.device("printer", store.DeviceInput{Kind: "printer"})
	for i, x := range []struct{ name, text string }{{"Black", "25%"}, {"Waste", "some left"}, {"Cyan", "empty"}, {"Drum", "timeout"}} {
		id, err := e.st.CreateCheck(ctx, pr, store.CheckInput{Type: store.CheckSNMPSupply, Name: x.name, Params: store.CheckParams{OID: "1." + strconv.Itoa(i+1), Descr: x.name}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.st.SaveResults(ctx, []store.CheckResult{{CheckID: id, At: e.now, Status: store.StatusUp, Text: x.text}}); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range e.page(tok, "cursor=").Devices {
		switch d.ID {
		case sw:
			if len(d.Units) != 2 || d.Units[1].Serial != "2" || d.Firmware != nil {
				t.Fatalf("stack %+v", d)
			}
		case pr:
			got := ""
			for _, s := range d.Supplies {
				if s.LevelPct == nil {
					got += s.Name + "=? "
				} else {
					got += s.Name + "=" + strconv.Itoa(*s.LevelPct) + " "
				}
			}
			if got != "Black=25 Waste=? Cyan=0 Drum=? " {
				t.Fatalf("supplies %s", got)
			}
		}
	}
	if !strings.Contains(c.get("/devices/"+strconv.FormatInt(sw, 10)).body, "Stack members") {
		t.Fatal("the device page lacks the stack")
	}
}
