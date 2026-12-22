package web_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/store"
)

// fakeUpgrade answers in place of the internet and keeps the requests.
type fakeUpgrade struct {
	mu     sync.Mutex
	status int
	body   string
	err    error
	reqs   []*http.Request
}

func (f *fakeUpgrade) RoundTrip(r *http.Request) (*http.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reqs = append(f.reqs, r)
	if f.err != nil {
		return nil, f.err
	}
	return &http.Response{StatusCode: f.status, Header: http.Header{"Location": {"https://evil.example.com/"}}, Body: io.NopCloser(strings.NewReader(f.body)), Request: r}, nil
}

func (f *fakeUpgrade) count() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.reqs) }

// TestFirmwareLatest: off by default; when on, one plain request a day to
// the fixed address; only RouterOS 7 devices get a newest version; bad
// answers are refused and retried after six hours.
func TestFirmwareLatest(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c, _ := e.setupAdmin("192.168.1.10")
	tok := e.token("viewer")
	net := &fakeUpgrade{status: 200, body: "7.25.3 1796645366\n"}
	e.srv.FirmwareTransport = net
	fact := func(name, vendor, fw string) int64 {
		id := e.device(name, store.DeviceInput{})
		if err := e.st.SetFacts(ctx, id, store.Facts{Vendor: vendor, Firmware: fw, InventoryRead: true, Updated: e.now}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	fact("ros7", "MikroTik", "7.16.1")
	fact("ros6", "MikroTik", "6.49.10")
	fact("forti", "Fortinet", "7.2.5")
	fact("none", "MikroTik", "")
	latest := func() string {
		t.Helper()
		out := ""
		for _, d := range e.page(tok, "cursor=").Devices {
			switch {
			case d.Firmware == nil:
				out += d.Name + "=- "
			case d.Firmware.Latest == nil:
				if d.Firmware.LatestCheckedAt != nil || d.Firmware.Source != nil {
					t.Fatalf("%+v", d.Firmware)
				}
				out += d.Name + "=null "
			default:
				if d.Firmware.LatestCheckedAt == nil || d.Firmware.Source == nil || *d.Firmware.Source != "mikrotik-stable" {
					t.Fatalf("%+v", d.Firmware)
				}
				out += d.Name + "=" + *d.Firmware.Latest + " "
			}
		}
		return strings.TrimSpace(out)
	}
	const unknown = "ros7=null ros6=null forti=null none=-"

	e.srv.CheckFirmware(ctx)
	if net.count() != 0 || latest() != unknown {
		t.Fatalf("asked although off: %d, %s", net.count(), latest())
	}
	if r := c.get("/settings/version"); !strings.Contains(r.body, "Look up the newest RouterOS version once a day") {
		t.Fatal("no setting")
	}
	wait := func(n int) {
		t.Helper()
		for range 200 {
			if net.count() >= n {
				e.srv.CheckFirmware(ctx) // returns when the running one is done
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if net.count() != n {
			t.Fatalf("%d requests, want %d", net.count(), n)
		}
	}
	if r := c.post("/settings/version/firmware", "enabled", "1"); r.code != http.StatusSeeOther {
		t.Fatalf("setting: %d", r.code)
	}
	wait(1)
	r := net.reqs[0]
	if r.Method != "GET" || r.URL.String() != "https://upgrade.mikrotik.com/routeros/NEWESTa7.stable" || r.Body != nil || len(r.Header) != 1 || r.Header.Get("User-Agent") != "WatchZit" {
		t.Fatalf("request %s %s %v", r.Method, r.URL, r.Header)
	}
	if got := latest(); got != "ros7=7.25.3 ros6=null forti=null none=-" {
		t.Fatal(got)
	}
	if b := c.get("/devices/1").body; !strings.Contains(b, "newest: 7.25.3") {
		t.Fatal("the device page does not show the newest version")
	}
	// off and on again, and a day long: no more requests
	c.post("/settings/version/firmware")
	if latest() != unknown {
		t.Fatal("still shown after it was switched off")
	}
	c.post("/settings/version/firmware", "enabled", "1")
	for range 23 {
		e.now = e.now.Add(time.Hour)
		e.srv.CheckFirmware(ctx)
	}
	wait(1)

	// bad answers: refused, the old one stays, retried after six hours
	e.now = e.now.Add(2 * time.Hour)
	for i, bad := range []*fakeUpgrade{{status: 200, body: "<html>login</html>"}, {status: 302, body: ""}, {status: 200, body: "7.99.1 1796645366\n" + strings.Repeat(" ", 5000)},
		{status: 500, body: "7.99.1 1796645366\n"}, {err: errors.New("no route")}, {status: 200, body: "7.99beta1 1796645366\n"}, {status: 200, body: "8.1 1796645366\n"}, {status: 200, body: "7.99.1 1796645366\n\n"}} {
		net.status, net.body, net.err = bad.status, bad.body, bad.err
		n := net.count()
		e.srv.CheckFirmware(ctx)
		e.now = e.now.Add(5 * time.Hour)
		e.srv.CheckFirmware(ctx)
		if net.count() != n+1 {
			t.Fatalf("answer %d: %d requests", i, net.count()-n)
		}
		if got := latest(); !strings.HasPrefix(got, "ros7=7.25.3 ") {
			t.Fatalf("answer %d accepted: %s", i, got)
		}
		e.now = e.now.Add(time.Hour + time.Second)
	}
	net.status, net.body, net.err = 200, "7.26 1796745366", nil
	e.srv.CheckFirmware(ctx)
	if got := latest(); !strings.HasPrefix(got, "ros7=7.26 ") {
		t.Fatal(got)
	}
	if a, _ := e.st.Pool().Exec(ctx, `SELECT 1 FROM audit_log WHERE action='settings.firmware'`); a.RowsAffected() != 3 {
		t.Fatalf("%d audit entries", a.RowsAffected())
	}
}
