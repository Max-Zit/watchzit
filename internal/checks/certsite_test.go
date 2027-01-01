package checks

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/store"
)

// TestPostgresCertificate: with the certificate check on, the password goes
// only to a server with a trusted certificate for the name of the device.
func TestPostgresCertificate(t *testing.T) {
	ts := httptest.NewUnstartedServer(nil)
	ts.StartTLS()
	defer ts.Close()
	cert := &tls.Config{Certificates: ts.TLS.Certificates, MinVersion: tls.VersionTLS12}
	run := func(f *fakePG, host string, on bool) Result {
		return Run(context.Background(), store.CheckPostgres, store.CheckParams{Port: f.start(t), User: "u", TLS: on}, Target{Host: host, Addr: netip.MustParseAddr("127.0.0.1"), Secret: "MARKER"}, 5*time.Second)
	}
	noTLS, own := &fakePG{version: "16.1", clear: true}, &fakePG{version: "16.1", clear: true, cert: cert}
	if r := run(noTLS, "example.com", true); r.Up || len(noTLS.got) != 0 {
		t.Errorf("without TLS: %+v, %d passwords sent", r, len(noTLS.got))
	}
	if r := run(own, "example.com", true); r.Up || len(own.got) != 0 || !strings.Contains(r.Text, "certificate") {
		t.Errorf("not trusted: %+v, %d passwords sent", r, len(own.got))
	}
	if r := run(own, "example.com", false); !r.Up {
		t.Errorf("without the check: %+v", r)
	}
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PGSSLROOTCERT", ca) // stands for the certificates this computer trusts
	if r := run(own, "example.com", true); !r.Up || len(own.got) != 1 {
		t.Errorf("trusted, for the name: %+v", r)
	}
	if r := run(own, "db.example.net", true); r.Up || len(own.got) != 0 {
		t.Errorf("trusted, another name: %+v", r)
	}
}

// TestMySQLCertificate is the same for MySQL: no answer to the sign-in goes
// out without TLS or to a certificate nobody trusts.
func TestMySQLCertificate(t *testing.T) {
	ts := httptest.NewUnstartedServer(nil)
	ts.StartTLS()
	defer ts.Close()
	for _, offers := range []bool{false, true} {
		for _, on := range []bool{false, true} {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			got := make(chan bool, 1) // the sign-in arrived
			go func() {
				c, err := l.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				caps := uint32(1 | 1<<9 | 1<<15 | 1<<19) // long password, 4.1, secure connection, plugin auth
				if offers {
					caps |= 1 << 11
				}
				b := append([]byte{10}, "8.0.0\x00\x01\x00\x00\x00abcdefgh\x00"...)
				b = append(b, byte(caps), byte(caps>>8), 45, 2, 0, byte(caps>>16), byte(caps>>24), 21)
				b = append(b, "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00ijklmnopqrst\x00mysql_native_password\x00"...)
				_, _ = c.Write(append([]byte{byte(len(b)), 0, 0, 0}, b...))
				read := func(c net.Conn) int {
					h := make([]byte, 4)
					if _, err := io.ReadFull(c, h); err != nil {
						return 0
					}
					n, _ := io.ReadFull(c, make([]byte, int(h[0])|int(h[1])<<8))
					return n
				}
				n := read(c)
				if offers && n == 32 { // only the wish for TLS
					n = read(tls.Server(c, &tls.Config{Certificates: ts.TLS.Certificates, MinVersion: tls.VersionTLS12}))
				}
				got <- n > 0
			}()
			_, port, _ := net.SplitHostPort(l.Addr().String())
			p := store.CheckParams{User: "u", TLS: on}
			_, _ = fmt.Sscan(port, &p.Port)
			r := Run(context.Background(), store.CheckMySQL, p, Target{Host: "example.com", Addr: netip.MustParseAddr("127.0.0.1"), Secret: "MARKER"}, 5*time.Second)
			if sent := <-got; r.Up || sent == on {
				t.Errorf("TLS offered %v, check %v: sign-in sent %v, %+v", offers, on, sent, r)
			}
			_ = l.Close()
		}
	}
}

// TestUniFiSites: all sites of a check are read, and a site that cannot be
// read is an error, not a list with fewer access points.
func TestUniFiSites(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := map[string]int{"/proxy/network/api/s/default/stat/device": 1, "/proxy/network/api/s/x1ab2cd3/stat/device": 2}[r.URL.Path]
		switch {
		case n > 0:
			_, _ = fmt.Fprintf(w, `{"data":[{"type":"uap","name":"AP%d","mac":"F0:9F:C2:00:00:0%d","state":1,"num_sta":%d}]}`, n, n, n)
		case strings.HasPrefix(r.URL.Path, "/api/auth/"):
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()
	p, tg := target(t, srv)
	p.Vendor, p.User = "unifi", "monitor"
	for site, want := range map[string]string{"": "AP1 ", "x1ab2cd3": "AP2 ", "default,x1ab2cd3": "AP1 AP2 "} {
		p.Site = site
		r, err := WirelessAPI(context.Background(), p, tg)
		if err != nil {
			t.Fatalf("%q: %v", site, err)
		}
		got := ""
		for _, a := range r.APs {
			got += a.Name + " "
		}
		if got != want || r.Clients != strings.Count(want, "1")+2*strings.Count(want, "2") {
			t.Errorf("%q: %s, %d clients", site, got, r.Clients)
		}
	}
	p.Site = "default,gone"
	if _, err := WirelessAPI(context.Background(), p, tg); err == nil || !strings.Contains(err.Error(), "site gone") {
		t.Errorf("unknown site: %v", err)
	}
}
