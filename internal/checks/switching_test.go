package checks

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/store"
)

func target(t *testing.T, srv *httptest.Server) (store.CheckParams, Target) {
	t.Helper()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	return store.CheckParams{Port: port, Insecure: true, TimeoutMS: 5000}, Target{Host: u.Hostname(), Secret: "secret"}
}

func TestAOSCX(t *testing.T) {
	var loggedOut atomic.Bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/rest/v10.13/login":
			http.NotFound(w, r) // an older switch
		case r.URL.Path == "/rest/v10.08/login":
			_ = r.ParseForm()
			if r.Form.Get("username") != "monitor" || r.Form.Get("password") != "secret" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "id", Value: "s1"})
			w.Header().Set("X-Csrf-Token", "tok")
		case r.URL.Path == "/rest/v10.08/logout":
			loggedOut.Store(r.Header.Get("x-csrf-token") == "tok")
		case r.URL.Path == "/rest/v10.08/system/interfaces":
			if c, err := r.Cookie("id"); err != nil || c.Value != "s1" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{
			 "1/1/1": {"name":"1/1/1","port_security":{"enable":true,"client_limit":2},"port_access_security_violation":{"action":"shutdown"},
			           "port_access_security_violation_shutdown":true,"link_state":"down"},
			 "1/1/2": {"name":"1/1/2","port_security":{"enable":true,"client_limit":1},"link_state":"up","forwarding_state":{"forwarding":true,"blocking_trigger":"NONE"}},
			 "1/1/3": {"name":"1/1/3","port_security":{"enable":false},"link_state":"up"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	p, tg := target(t, srv)
	p.Vendor, p.User = "aoscx", "monitor"
	r, err := PortSecAPI(context.Background(), p, tg)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]store.PortSecurity{}
	for _, x := range r.PortSec {
		got[x.Port] = x
	}
	if len(got) != 2 || got["1/1/1"].Status != store.PortSecShutdown || got["1/1/1"].Action != "shutdown" || got["1/1/2"].Status != store.PortSecure || got["1/1/2"].MaxMACs != 1 {
		t.Fatalf("%+v", r.PortSec)
	}
	if !loggedOut.Load() {
		t.Fatal("no sign-out")
	}
	tg.Secret = "wrong"
	if _, err := PortSecAPI(context.Background(), p, tg); err == nil || !strings.Contains(err.Error(), "wrong user") {
		t.Fatalf("wrong password: %v", err)
	}
}

func TestFortiGate(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v2/cmdb/switch-controller/managed-switch":
			_, _ = w.Write([]byte(`{"results":[{"switch-id":"S108EN0001","ports":[
			 {"port-name":"port1","status":"up","learning-limit":2,"sticky-mac":"enable","port-security-policy":""},
			 {"port-name":"port2","status":"up","learning-limit":0,"sticky-mac":"disable","port-security-policy":"dot1x-staff"},
			 {"port-name":"port3","status":"up","learning-limit":0,"sticky-mac":"disable","port-security-policy":""}]}]}`))
		case "/api/v2/monitor/switch-controller/managed-switch/status":
			_, _ = w.Write([]byte(`{"results":[{"switch-id":"S108EN0001","ports":[{"interface":"port1","status":"up"},{"interface":"port2","status":"down"}]}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	p, tg := target(t, srv)
	p.Vendor = "fortigate"
	r, err := PortSecAPI(context.Background(), p, tg)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.PortSec) != 2 || r.PortSec[0].Port != "S108EN0001/port1" || r.PortSec[0].MaxMACs != 2 || r.PortSec[0].Action != "sticky MAC" ||
		r.PortSec[1].Status != store.PortSecDown || r.PortSec[1].Action != "802.1X dot1x-staff" {
		t.Fatalf("%+v", r.PortSec)
	}
}

func rosServer(t *testing.T, paths map[string]any) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, pw, _ := r.BasicAuth(); u != "monitor" || pw != "secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		v, ok := paths[strings.TrimPrefix(r.URL.Path, "/rest/")]
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":400,"message":"Bad Request","detail":"no such command"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(v)
	}))
}

func TestRouterOSPortSecurity(t *testing.T) {
	srv := rosServer(t, map[string]any{
		"interface/dot1x/server/state":  []map[string]string{{"interface": "ether2", "status": "authorized"}, {"interface": "ether3", "status": "rejected-holding"}, {"interface": "ether4", "status": "iface-down"}},
		"interface/dot1x/server/active": []map[string]string{{"interface": "ether2", "client-mac": "AA:BB:CC:00:00:01"}},
		"interface/bridge/port":         []map[string]string{{"interface": "ether5", "learn": "no", "disabled": "false"}, {"interface": "ether6", "learn": "auto"}},
	})
	defer srv.Close()
	p, tg := target(t, srv)
	p.Vendor, p.User = "routeros", "monitor"
	r, err := PortSecAPI(context.Background(), p, tg)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]store.PortSecurity{}
	for _, x := range r.PortSec {
		got[x.Port] = x
	}
	if len(got) != 4 || got["ether2"].Status != store.PortSecure || got["ether2"].CurMACs != 1 || got["ether2"].LastMAC != "aa:bb:cc:00:00:01" ||
		got["ether3"].Status != store.PortSecViolation || got["ether4"].Status != store.PortSecDown || got["ether5"].Status != store.PortSecure {
		t.Fatalf("%+v", r.PortSec)
	}
}

func TestCAPsMAN(t *testing.T) {
	srv := rosServer(t, map[string]any{ // the older caps-man package
		"caps-man/remote-cap":         []map[string]string{{"identity": "cap-lobby", "address": "10.0.9.21/4C:5E:0C:00:00:01", "base-mac": "4C:5E:0C:00:00:01", "board": "cAP ac", "state": "Run"}},
		"caps-man/registration-table": []map[string]string{{"interface": "cap-lobby-1"}, {"interface": "cap-lobby-2"}, {"interface": "other"}},
	})
	defer srv.Close()
	p, tg := target(t, srv)
	p.Vendor, p.User = "capsman", "monitor"
	r, err := WirelessAPI(context.Background(), p, tg)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.APs) != 1 || r.APs[0].MAC != "4c:5e:0c:00:00:01" || r.APs[0].Address != "10.0.9.21" || !r.APs[0].Up || r.APs[0].Clients != 2 || r.Clients != 3 || r.APs[0].Model != "cAP ac" {
		t.Fatalf("%+v", r)
	}
}

// Clients belong to a CAP only when its identity is a whole word of the
// interface name: "cap1" does not count the clients of "cap10".
func TestCAPInterfaceOf(t *testing.T) {
	for _, c := range []struct {
		ifc, identity string
		want          bool
	}{
		{"cap1", "cap1", true},
		{"cap1-2", "cap1", true},
		{"wifi-CAP1", "cap1", true},
		{"cap10", "cap1", false},
		{"cap10-1", "cap1", false},
		{"mycap1", "cap1", false},
		{"cap10-cap1-1", "cap1", true},
		{"cap1", "", false},
	} {
		if got := capInterfaceOf(c.ifc, c.identity); got != c.want {
			t.Errorf("%q of %q: %v", c.ifc, c.identity, got)
		}
	}
	r := parseCAPsMAN(context.Background(), []map[string]any{{"identity": "cap1"}, {"identity": "cap10"}},
		[]map[string]any{{"interface": "cap1-1"}, {"interface": "cap10-1"}, {"interface": "cap10-2"}})
	if r.APs[0].Clients != 1 || r.APs[1].Clients != 2 {
		t.Fatalf("%+v", r.APs)
	}
}

func TestUniFi(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/auth/login":
			http.NotFound(w, r) // a self-hosted controller, not UniFi OS
		case "/api/login":
			http.SetCookie(w, &http.Cookie{Name: "unifises", Value: "x"})
		case "/api/logout":
		case "/api/s/default/stat/device":
			if _, err := r.Cookie("unifises"); err != nil {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"data":[
			 {"type":"uap","name":"AP Floor 1","mac":"F0:9F:C2:00:00:01","ip":"10.0.7.5","model":"U6LR","state":1,"num_sta":12,"radio_table_stats":[{"channel":6},{"channel":44}]},
			 {"type":"uap","name":"AP Floor 2","mac":"f0:9f:c2:00:00:02","ip":"10.0.7.6","model":"U6LR","state":0,"num_sta":0},
			 {"type":"usw","name":"Switch","mac":"f0:9f:c2:00:00:03"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	p, tg := target(t, srv)
	p.Vendor, p.User = "unifi", "monitor"
	r, err := WirelessAPI(context.Background(), p, tg)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.APs) != 2 || r.APs[0].Channels != "6, 44" || r.APs[0].Clients != 12 || !r.APs[0].Up || r.APs[1].Up || r.APs[0].MAC != "f0:9f:c2:00:00:01" || r.Clients != 12 {
		t.Fatalf("%+v", r)
	}
}

// ntpServer answers like an NTP server whose clock is ahead.
func ntpServer(t *testing.T, ahead time.Duration, stratum byte) netip.AddrPort {
	t.Helper()
	c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	stamp := func(b []byte, tm time.Time) {
		d := tm.Sub(ntpEpoch)
		binary.BigEndian.PutUint32(b[:4], uint32(d/time.Second))
		binary.BigEndian.PutUint32(b[4:8], uint32(uint64(d%time.Second)<<32/uint64(time.Second)))
	}
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			if n < 48 {
				continue
			}
			resp := make([]byte, 48)
			resp[0], resp[1] = 0x24, stratum // version 4, server
			copy(resp[24:32], buf[40:48])    // origin = the client's transmit stamp
			now := time.Now().Add(ahead)
			stamp(resp[32:40], now)
			stamp(resp[40:48], now)
			_, _ = c.WriteToUDPAddrPort(resp, from)
		}
	}()
	return c.LocalAddr().(*net.UDPAddr).AddrPort()
}

func TestNTP(t *testing.T) {
	ap := ntpServer(t, 3*time.Second, 2)
	r := NTP(context.Background(), store.CheckParams{Port: int(ap.Port())}, Target{Addr: ap.Addr()})
	if !r.Up || r.Values["clock_offset_s"] < 2.9 || r.Values["clock_offset_s"] > 3.1 || r.Values["stratum"] != 2 || !strings.HasPrefix(r.Text, "clock +") { // +3.0 s, or +2.99… under load
		t.Fatalf("%+v", r)
	}
	ap = ntpServer(t, -90*time.Second, 16)
	r = NTP(context.Background(), store.CheckParams{Port: int(ap.Port())}, Target{Addr: ap.Addr()})
	if r.Up || r.Values["clock_offset_s"] < 89 || !strings.Contains(r.Text, "not synchronised") || !strings.Contains(r.Text, "−90 s") {
		t.Fatalf("unsynchronised: %+v", r)
	}
	// an answer that does not echo the request is ignored (spoofing)
	if _, ok := parseNTP(make([]byte, 48), []byte{1, 2, 3, 4, 5, 6, 7, 8}, time.Now(), time.Now()); ok {
		t.Fatal("answer without the nonce accepted")
	}
	// a zero receive or transmit time stamp is no time (it would read as
	// 2036, "+9 years", and up)
	nonce := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	now := time.Now()
	for _, zero := range []int{32, 40} {
		b := make([]byte, 48)
		b[0], b[1] = 0x24, 2 // version 4, server, stratum 2
		copy(b[24:32], nonce)
		sec := uint32(now.Sub(ntpEpoch) / time.Second)
		binary.BigEndian.PutUint32(b[32:], sec)
		binary.BigEndian.PutUint32(b[40:], sec)
		clear(b[zero : zero+8])
		if r, ok := parseNTP(b, nonce, now, now); ok {
			t.Fatalf("zero time stamp at %d accepted: %+v", zero, r)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	silent, _ := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	defer silent.Close()
	if _, err := QueryNTP(ctx, silent.LocalAddr().(*net.UDPAddr).AddrPort(), time.Now); err == nil || !strings.Contains(err.Error(), "no answer") {
		t.Fatalf("silent server: %v", err)
	}
}
