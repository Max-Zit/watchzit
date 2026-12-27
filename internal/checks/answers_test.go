package checks

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"

	"github.com/max-zit/watchzit/internal/datasource"
	"github.com/max-zit/watchzit/internal/store"
)

// Answers that a working device does not give: a check must take them as a
// result, keep its password and never call them a measured value.

func portOf(t *testing.T, u string) int {
	t.Helper()
	x, err := url.Parse(u)
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(x.Port())
	return n
}

func TestRouterOSWithoutVersion(t *testing.T) {
	for body, up := range map[string]bool{`{}`: false, `null`: false, `{"version":""}`: false, `{"version":" "}`: false, `{"version":7}`: false,
		`{"cpu-load":"5"}`: true, `{"version":"7.20 (stable)"}`: true} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body) }))
		r := Run(context.Background(), store.CheckRouterOS, store.CheckParams{Port: portOf(t, s.URL), User: "u"}, Target{Host: "127.0.0.1", Secret: "x"}, 3*time.Second)
		s.Close()
		if r.Up != up {
			t.Errorf("%s: up %v, %q", body, r.Up, r.Text)
		}
	}
}

// fakePG is a PostgreSQL server that answers the one query of the check.
type fakePG struct {
	version string
	clear   bool        // asks for the password in clear text
	cert    *tls.Config // nil: offers no TLS
	got     chan string // the passwords it was sent
}

func (f *fakePG) start(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	f.got = make(chan string, 10)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func (f *fakePG) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	b := pgproto3.NewBackend(c, c)
	for {
		m, err := b.ReceiveStartupMessage()
		if err != nil {
			return
		}
		if _, ok := m.(*pgproto3.SSLRequest); !ok {
			break
		}
		if f.cert == nil {
			_, _ = c.Write([]byte("N"))
			continue
		}
		_, _ = c.Write([]byte("S"))
		c = tls.Server(c, f.cert)
		b = pgproto3.NewBackend(c, c)
	}
	if f.clear {
		b.Send(&pgproto3.AuthenticationCleartextPassword{})
		if b.Flush() != nil {
			return
		}
		m, err := b.Receive()
		if err != nil {
			return
		}
		if p, ok := m.(*pgproto3.PasswordMessage); ok {
			f.got <- p.Password
		}
	}
	b.Send(&pgproto3.AuthenticationOk{})
	b.Send(&pgproto3.BackendKeyData{ProcessID: 1, SecretKey: []byte{0, 0, 0, 1}})
	b.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
	for b.Flush() == nil {
		m, err := b.Receive()
		if err != nil {
			return
		}
		switch m.(type) {
		case *pgproto3.Parse:
			b.Send(&pgproto3.ParseComplete{})
		case *pgproto3.Describe:
			b.Send(&pgproto3.ParameterDescription{})
			b.Send(&pgproto3.RowDescription{Fields: []pgproto3.FieldDescription{{Name: []byte("a"), DataTypeOID: 25, DataTypeSize: -1, TypeModifier: -1},
				{Name: []byte("b"), DataTypeOID: 20, DataTypeSize: 8, TypeModifier: -1}}})
		case *pgproto3.Bind:
			b.Send(&pgproto3.BindComplete{})
		case *pgproto3.Execute:
			b.Send(&pgproto3.DataRow{Values: [][]byte{[]byte(f.version), {0, 0, 0, 0, 0, 0, 0, 5}}})
			b.Send(&pgproto3.CommandComplete{CommandTag: []byte("SELECT 1")})
		case *pgproto3.Sync:
			b.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
		}
	}
}

// ownAddr is an address of this machine other than 127.0.0.1.
func ownAddr(t *testing.T) netip.Addr {
	t.Helper()
	as, _ := net.InterfaceAddrs()
	for _, a := range as {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() && !p.Addr().IsLoopback() && !p.Addr().IsLinkLocalUnicast() {
			return p.Addr()
		}
	}
	t.Skip("this machine has no network address")
	return netip.Addr{}
}

func runPG(port int, addr netip.Addr) Result {
	return Run(context.Background(), store.CheckPostgres, store.CheckParams{Port: port, User: "u"}, Target{Host: "db", Addr: addr, Secret: "MARKER"}, 5*time.Second)
}

func TestPostgresWithoutVersion(t *testing.T) {
	for _, v := range []string{"16.1", "", " "} {
		f := &fakePG{version: v}
		if r := runPG(f.start(t), netip.MustParseAddr("127.0.0.1")); !r.Up || r.Values["connections"] != 5 {
			t.Errorf("version %q: %+v", v, r)
		}
	}
}

// TestPostgresClearPassword: the password itself goes only over TLS.
func TestPostgresClearPassword(t *testing.T) {
	plain := &fakePG{version: "16.1", clear: true}
	addr := ownAddr(t)
	r := runPG(plain.start(t), addr)
	if r.Up || r.Text != datasource.ErrClearPassword.Error() || len(plain.got) != 0 {
		t.Fatalf("without TLS: %+v, %d passwords sent", r, len(plain.got))
	}
	ts := httptest.NewUnstartedServer(nil)
	ts.StartTLS()
	defer ts.Close()
	enc := &fakePG{version: "16.1", clear: true, cert: &tls.Config{Certificates: ts.TLS.Certificates, MinVersion: tls.VersionTLS12}}
	if r := runPG(enc.start(t), addr); !r.Up || len(enc.got) != 1 || <-enc.got != "MARKER" {
		t.Fatalf("with TLS: %+v", r)
	}
	src := datasource.Config{Kind: datasource.Postgres, Address: addr.String() + ":" + strconv.Itoa(plain.start(t)), User: "u", Secret: "MARKER"}
	if err := datasource.Test(context.Background(), src); err != datasource.ErrClearPassword || len(plain.got) != 0 {
		t.Fatalf("data source: %v", err)
	}
	src.TLS = "disable" // chosen by the administrator
	_ = datasource.Test(context.Background(), src)
	if len(plain.got) != 1 {
		t.Fatal("a data source without encryption does not sign in any more")
	}
}

// TestWinRMEncryptedTooEarly: an encrypted answer before the sign-in.
func TestWinRMEncryptedTooEarly(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", `multipart/encrypted;protocol="application/HTTP-SPNEGO-session-encrypted"`)
		_, _ = io.WriteString(w, "--"+encBoundary+"\r\nContent-Type: application/octet-stream\r\n\x10\x00\x00\x00"+strings.Repeat("x", 40)+"--"+encBoundary+"--\r\n")
	}))
	defer s.Close()
	r := Run(context.Background(), store.CheckWinRM, store.CheckParams{Port: portOf(t, s.URL), User: "u"}, Target{Host: "127.0.0.1", Addr: netip.MustParseAddr("127.0.0.1"), Secret: "x"}, 3*time.Second)
	if r.Up || !strings.Contains(r.Text, "before the sign-in") {
		t.Fatalf("%+v", r)
	}
}

// TestPageNotReadToEnd: a page that breaks off is no page that works; one
// that is larger than what is read is fine.
func TestPageNotReadToEnd(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/large" {
			_, _ = w.Write(make([]byte, maxPage+100000))
			return
		}
		w.Header().Set("Content-Length", "100000")
		_, _ = io.WriteString(w, "welcome")
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	}))
	defer s.Close()
	s.Config.ErrorLog = nil
	ctx := context.Background()
	for path, up := range map[string]bool{"/large": true, "/cut": false} {
		r := Run(ctx, store.CheckHTTP, store.CheckParams{URL: s.URL + path}, Target{}, 5*time.Second)
		if r.Up != up || strings.Contains(r.Text, "not read to its end") == up || r.Values["status_code"] != 200 {
			t.Errorf("%s: %+v", path, r)
		}
		r = Run(ctx, store.CheckScenario, store.CheckParams{URL: s.URL, Steps: []store.WebStep{{Method: "GET", URL: path}}}, Target{}, 5*time.Second)
		if r.Up != up {
			t.Errorf("scenario %s: %+v", path, r)
		}
	}
	if r := Run(ctx, store.CheckHTTP, store.CheckParams{URL: s.URL + "/cut", Contains: "welcome"}, Target{}, 5*time.Second); r.Up {
		t.Errorf("cut page with the text: %+v", r)
	}
}

// TestStreamIsUp: a camera or radio stream has no end; it is up while it
// sends, and down when it got stuck.
func TestStreamIsUp(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for i := 0; r.Context().Err() == nil; i++ {
			if r.URL.Path == "/live" || i < 3 {
				_, _ = w.Write(make([]byte, 1600))
				w.(http.Flusher).Flush()
			}
			time.Sleep(50 * time.Millisecond)
		}
	}))
	defer s.Close()
	for path, up := range map[string]bool{"/live": true, "/stuck": false} {
		r := Run(context.Background(), store.CheckHTTP, store.CheckParams{URL: s.URL + path}, Target{}, 1500*time.Millisecond)
		if r.Up != up {
			t.Errorf("%s: %+v", path, r)
		}
	}
}

// TestSecretStaysAtItsAddress: no redirect takes a password or a token to
// another address.
func TestSecretStaysAtItsAddress(t *testing.T) {
	got := ""
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = r.Method + " " + string(b) + r.Header.Get("Authorization")
		_, _ = io.WriteString(w, `{"x":5}`)
	}))
	defer other.Close()
	to, code := "", http.StatusTemporaryRedirect
	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/here" {
			b, _ := io.ReadAll(r.Body)
			got = r.Method + " " + string(b) + r.Header.Get("Authorization")
			_, _ = io.WriteString(w, `{"x":5}`)
			return
		}
		http.Redirect(w, r, to, code)
	}))
	defer site.Close()
	ctx, target := context.Background(), Target{Host: "127.0.0.1", Secret: "MARKER"}
	login := func(body string) Result {
		got = ""
		return Run(ctx, store.CheckScenario, store.CheckParams{URL: site.URL, Insecure: true, Steps: []store.WebStep{{Method: "POST", URL: "/login", Body: body}}}, target, 3*time.Second)
	}
	js := func() Result {
		got = ""
		return Run(ctx, store.CheckJSON, store.CheckParams{URL: site.URL, Insecure: true, Auth: "bearer", Path: "x"}, target, 3*time.Second)
	}
	for _, u := range []string{strings.Replace(other.URL, "127.0.0.1", "localhost", 1), other.URL} { // another host; another port and http
		to = u + "/x"
		if r := login("p={secret}"); r.Up || got != "" || !strings.Contains(r.Text, "the password is not sent there") {
			t.Errorf("form to %s: %+v, it got %q", u, r, got)
		}
		if r := login("p=1"); !r.Up || got != "POST p=1" {
			t.Errorf("form without a password to %s: %+v, it got %q", u, r, got)
		}
		if r := js(); !r.Up || got != "GET " {
			t.Errorf("token to %s: %+v, it got %q", u, r, got)
		}
		got = ""
		if _, err := apiCall(ctx, apiClient(true), http.MethodPost, site.URL+"/api/auth/login", strings.NewReader("MARKER"), nil, nil); err == nil || got != "" {
			t.Errorf("device API to %s: %v, it got %q", u, err, got)
		}
	}
	if err := rosGetter(ctx, store.CheckParams{Port: portOf(t, site.URL), TLS: true, Insecure: true, User: "u"}, target)("system/resource", &struct{}{}); err == nil || got != "" {
		t.Errorf("RouterOS: %v, it got %q", err, got)
	}
	// at the same address all goes on as before
	to = "/here"
	if r := login("p={secret}"); !r.Up || got != "POST p=MARKER" {
		t.Errorf("form at home: %+v, it got %q", r, got)
	}
	if r := js(); !r.Up || got != "GET Bearer MARKER" {
		t.Errorf("token at home: %+v, it got %q", r, got)
	}
	// a sign-in that answers with a page elsewhere (303) sends no form there
	to, code = other.URL+"/x", http.StatusSeeOther
	if r := login("p={secret}"); !r.Up || got != "GET " {
		t.Errorf("see other: %+v, it got %q", r, got)
	}
}

func TestSameOrigin(t *testing.T) {
	for _, c := range []struct {
		from, to string
		want     bool
	}{
		{"https://a.example/x", "https://A.example:443/y", true},
		{"http://a.example/", "http://a.example:80/", true},
		{"http://a.example/", "https://a.example/", true},
		{"https://a.example/", "http://a.example/", false},
		{"http://a.example:8080/", "https://a.example/", false},
		{"http://a.example/", "https://a.example:8443/", false},
		{"https://a.example/", "https://b.a.example/", false},
	} {
		from, _ := url.Parse(c.from)
		to, _ := url.Parse(c.to)
		if got := sameOrigin(from, to); got != c.want {
			t.Errorf("%s → %s: %v", c.from, c.to, got)
		}
	}
}

// TestNoNumbers: "nan" and "inf" are no measured values, and no number is
// larger than the database keeps.
func TestNoNumbers(t *testing.T) {
	finite := func(name string, r Result) {
		t.Helper()
		for k, v := range r.Values {
			if math.IsNaN(v) || math.IsInf(v, 0) {
				t.Errorf("%s: %s is %v", name, k, v)
			}
		}
	}
	r, err := parseLinux("nan\n@@\ninf 1 1\n@@\nMemTotal: inf kB\nMemAvailable: nan\nSwapTotal: 100\nSwapFree: 50\n@@\ncpu nan nan nan nan nan\ncpu 1 2 3 4 5\n@@\n/dev/sda1 inf nan 1 1 /\n@@\n\n")
	if err != nil || len(r.Values) != 1 || r.Values["swap_pct"] != 50 {
		t.Errorf("Linux: %+v %v", r, err)
	}
	w := windowsResult([]map[string]string{{"TotalVisibleMemorySize": "inf", "FreePhysicalMemory": "inf"}}, []map[string]string{{"LoadPercentage": "inf"}},
		[]map[string]string{{"DeviceID": "C:", "Size": "inf", "FreeSpace": "1"}}, time.Now())
	if len(w.Values) != 0 {
		t.Errorf("Windows: %+v", w)
	}
	if _, ok := rosDuration(strings.Repeat("9", 400)); ok {
		t.Error("an endless uptime is taken")
	}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, `{"x":1e305,"y":"nan"}`) }))
	defer s.Close()
	js := func(path string, scale float64) Result {
		return Run(context.Background(), store.CheckJSON, store.CheckParams{URL: s.URL, Path: path, Scale: scale}, Target{}, 3*time.Second)
	}
	if r := js("x", 0); !r.Up || r.Values["value"] != 1e305 {
		t.Errorf("a large value: %+v", r)
	}
	if r := js("x", 1e10); r.Up {
		t.Errorf("a value that overflows: %+v", r)
	} else {
		finite("scaled", r)
	}
	if r := js("y", 0); r.Up {
		t.Errorf("nan: %+v", r)
	}
	if n := intOf(map[string]any{"n": 1e300}, "n"); n != math.MaxInt32 {
		t.Errorf("1e300 is %d", n)
	}
	if n := intOf(map[string]any{"n": -1e300}, "n"); n != math.MinInt32 {
		t.Errorf("-1e300 is %d", n)
	}
}

// TestTLSByAddress: without a name the certificate cannot be compared with
// one, and the text says so.
func TestTLSByAddress(t *testing.T) {
	s := httptest.NewTLSServer(nil)
	defer s.Close()
	tlsRoots = x509.NewCertPool()
	tlsRoots.AddCert(s.Certificate())
	defer func() { tlsRoots = nil }()
	run := func(p store.CheckParams) Result {
		p.Port = portOf(t, s.URL)
		return Run(context.Background(), store.CheckTLS, p, Target{Host: "127.0.0.1", Addr: netip.MustParseAddr("127.0.0.1")}, 3*time.Second)
	}
	const note = ", name not checked"
	if r := run(store.CheckParams{}); !r.Up || !strings.HasSuffix(r.Text, note) {
		t.Errorf("by address: %+v", r)
	}
	if r := run(store.CheckParams{Query: "example.com"}); !r.Up || strings.Contains(r.Text, note) {
		t.Errorf("by name: %+v", r)
	}
	if r := run(store.CheckParams{Query: "other.test"}); r.Up {
		t.Errorf("another name: %+v", r)
	}
	if r := run(store.CheckParams{Insecure: true}); !r.Up || strings.Contains(r.Text, note) {
		t.Errorf("not verified: %+v", r)
	}
}
