package web_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"image"
	"image/png"
	"io"
	"log/slog"
	"math/big"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crewjam/saml"

	"github.com/max-zit/watchzit/internal/logrecv"
	"github.com/max-zit/watchzit/internal/poller"
	"github.com/max-zit/watchzit/internal/store"
	"github.com/max-zit/watchzit/internal/web"
)

// readCounter counts what is read of a body.
type readCounter struct {
	r io.Reader
	n int64
}

func (c *readCounter) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// form is a multipart body with one field and a file of size bytes.
func form(field, value, file string, content []byte) (body []byte, contentType string) {
	var b bytes.Buffer
	m := multipart.NewWriter(&b)
	_ = m.WriteField(field, value)
	w, _ := m.CreateFormFile(file, "x.bin")
	_, _ = w.Write(content)
	_ = m.Close()
	return b.Bytes(), m.FormDataContentType()
}

// send posts a body of this kind as the client; length -1: not announced.
func (c *client) send(h http.Handler, method, path, contentType string, body io.Reader, length int64) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://wz.test"+path, body)
	r.RemoteAddr, r.ContentLength = c.ip+":50000", length
	r.Header.Set("Content-Type", contentType)
	r.Header.Set("Origin", "http://wz.test")
	for k, v := range c.cookies {
		r.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	for _, ck := range w.Result().Cookies() {
		c.cookies[ck.Name] = ck.Value
	}
	return w
}

// TestBodyOfGetNotRead: a form or file sent with a GET is not read, neither
// before nor after the sign-in, on both listeners.
func TestBodyOfGetNotRead(t *testing.T) {
	e := newEnv(t)
	c, _ := e.setupAdmin("192.168.1.10")
	guest := e.client("192.168.1.11")
	body, ct := form("next", "/from-the-body", "f", make([]byte, 1<<20))
	try := func(c *client, h http.Handler, method, path string) *httptest.ResponseRecorder {
		t.Helper()
		b := &readCounter{r: bytes.NewReader(body)}
		w := c.send(h, method, path, ct, b, int64(len(body)))
		if b.n != 0 {
			t.Errorf("%s %s read %d bytes", method, path, b.n)
		}
		return w
	}
	for _, p := range []string{"/login?next=/maps", "/login/sso", "/login/sso/callback?state=x", "/login/2fa", "/setup", "/connect", "/kiosk/x", "/api/v1/status", "/api/v1/zit/info", "/static/app.js"} {
		try(guest, e.h, http.MethodGet, p)
		try(guest, e.h, http.MethodHead, p)
	}
	for _, p := range []string{"/logs", "/devices", "/reports"} {
		try(c, e.h, http.MethodGet, p)
	}
	if w := try(guest, e.h, http.MethodGet, "/login?next=/maps"); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `value="/maps"`) {
		t.Errorf("sign-in page: %d", w.Code)
	}
	agents := e.srv.AgentHandler()
	for _, p := range []string{"/agent/health", "/agent/connect", "/agent/download/x"} {
		try(guest, agents, http.MethodGet, p)
	}
}

// TestBodyLimits: an ordinary form has a limit, announced or not; the uploads
// have their own, larger ones and say what was wrong.
func TestBodyLimits(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	e := newEnv(t)
	c, _ := e.setupAdmin("192.168.1.10")
	big, ct := form("name", "Big", "f", make([]byte, 11<<20))
	if w := c.send(e.h, http.MethodPost, "/groups", ct, bytes.NewReader(big), int64(len(big))); w.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("a form of 11 MB: %d", w.Code)
	}
	b := &readCounter{r: bytes.NewReader(big)}
	if c.send(e.h, http.MethodPost, "/groups", ct, b, -1); b.n > 10<<20+64<<10 {
		t.Errorf("a form of unknown length: %d bytes read", b.n)
	}
	if gs, _ := e.st.Groups(context.Background()); len(gs) != 0 {
		t.Errorf("groups: %v", gs)
	}
	b = &readCounter{r: bytes.NewReader(big)}
	if c.send(e.srv.AgentHandler(), http.MethodPost, "/agent/enroll", ct, b, -1); b.n > 17<<10 {
		t.Errorf("enrollment: %d bytes read", b.n)
	}
	// a form with much in it still works
	ok, ct := form("name", "Big", "f", make([]byte, 9<<20))
	if w := c.send(e.h, http.MethodPost, "/groups", ct, bytes.NewReader(ok), int64(len(ok))); w.Code != http.StatusSeeOther {
		t.Errorf("a form of 9 MB: %d", w.Code)
	}

	// a capture of 15 MB
	le := binary.LittleEndian
	pcap := le.AppendUint32(nil, 0xa1b2c3d4)
	pcap = le.AppendUint16(le.AppendUint16(pcap, 2), 4)
	for _, v := range []uint32{0, 0, 65535, 1} {
		pcap = le.AppendUint32(pcap, v)
	}
	for range 10000 {
		for _, v := range []uint32{1, 0, 1500, 1500} {
			pcap = le.AppendUint32(pcap, v)
		}
		pcap = append(pcap, make([]byte, 1500)...)
	}
	up, ct := form("x", "y", "file", pcap)
	if w := c.send(e.h, http.MethodPost, "/discovery/capture", ct, bytes.NewReader(up), int64(len(up))); w.Code != http.StatusSeeOther {
		t.Errorf("capture: %d", w.Code)
	}
	if !strings.Contains(c.get("/discovery/capture").body, "10000 packets read") {
		t.Error("the capture was not read")
	}
	if w := c.send(e.h, http.MethodPost, "/settings/version/upload", ct, bytes.NewReader(up), int64(len(up))); w.Code != http.StatusSeeOther {
		t.Errorf("release upload: %d", w.Code)
	}
	up, ct = form("x", "y", "file", make([]byte, 11<<20))
	if w := c.send(e.h, http.MethodPost, "/assets", ct, bytes.NewReader(up), int64(len(up))); !strings.Contains(w.Body.String(), "at most 8 MB") {
		t.Errorf("large picture: %d %s", w.Code, w.Body.String())
	}

	// pictures leave no temporary files
	var pic bytes.Buffer
	if err := png.Encode(&pic, image.NewGray(image.Rect(0, 0, 8, 8))); err != nil {
		t.Fatal(err)
	}
	up, ct = form("kind", "icon", "file", append(pic.Bytes(), make([]byte, 7<<20)...))
	for _, p := range []string{"/assets", "/pictures/upload"} {
		if w := c.send(e.h, http.MethodPost, p, ct, bytes.NewReader(up), int64(len(up))); w.Code >= 400 {
			t.Errorf("%s: %d %s", p, w.Code, w.Body.String())
		}
	}
	if left, _ := os.ReadDir(os.TempDir()); len(left) != 0 {
		t.Errorf("%d temporary files left, e.g. %s", len(left), left[0].Name())
	}
}

// fakeIDP is a SAML identity provider with several services.
type fakeIDP struct {
	idp saml.IdentityProvider
	sps map[string]*saml.EntityDescriptor
}

func (f *fakeIDP) GetServiceProvider(_ *http.Request, id string) (*saml.EntityDescriptor, error) {
	if d := f.sps[id]; d != nil {
		return d, nil
	}
	return nil, os.ErrNotExist
}

func (f *fakeIDP) GetSession(http.ResponseWriter, *http.Request, *saml.IdpAuthnRequest) *saml.Session {
	now := time.Now()
	return &saml.Session{ID: "1", Index: "1", CreateTime: now, ExpireTime: now.Add(time.Hour), NameID: "ana", UserName: "ana"}
}

func newFakeIDP(t *testing.T) *fakeIDP {
	t.Helper()
	f := &fakeIDP{sps: map[string]*saml.EntityDescriptor{}}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tpl := x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, &tpl, &tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	u := func(p string) url.URL { return url.URL{Scheme: "https", Host: "idp.test", Path: p} }
	f.idp = saml.IdentityProvider{Key: key, Certificate: cert, MetadataURL: u("/metadata"), SSOURL: u("/sso"), ServiceProviderProvider: f, SessionProvider: f}
	return f
}

// register adds a service by its metadata.
func (f *fakeIDP) register(t *testing.T, metadata string) {
	t.Helper()
	d := &saml.EntityDescriptor{}
	if err := xml.Unmarshal([]byte(metadata), d); err != nil {
		t.Fatal(err)
	}
	f.sps[d.EntityID] = d
}

var formValueRE = regexp.MustCompile(`name="(SAMLResponse|RelayState)" value="([^"]*)"`)

// answer is what the provider posts for a request (the address a service
// redirected to).
func (f *fakeIDP) answer(t *testing.T, ip, to string) url.Values {
	t.Helper()
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, to, nil)
	r.RemoteAddr = ip + ":50000"
	f.idp.ServeSSO(w, r)
	v := url.Values{}
	for _, m := range formValueRE.FindAllStringSubmatch(w.Body.String(), -1) {
		v.Set(m[1], html.UnescapeString(m[2]))
	}
	if v.Get("SAMLResponse") == "" {
		t.Fatalf("no answer of the identity provider: %d %s", w.Code, w.Body.String())
	}
	return v
}

// TestSAMLAnswerForAnotherService: an answer that the same identity provider
// made for another service does not sign in, whatever Host the browser
// sends. Settings saved before the address was stored go on working, and
// administrators are asked to save it.
func TestSAMLAnswerForAnotherService(t *testing.T) {
	e := newEnv(t)
	c, _ := e.setupAdmin("192.168.1.10")
	// the same console with a log to read
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	srv, err := web.New(context.Background(), e.st, e.db, poller.New(e.st, e.db, log), log)
	if err != nil {
		t.Fatal(err)
	}
	srv.SetClock(func() time.Time { return e.now })
	e.srv, e.h = srv, srv.Handler()
	f := newFakeIDP(t)
	md, err := xml.Marshal(f.idp.Metadata())
	if err != nil {
		t.Fatal(err)
	}
	save := func(kv ...string) string {
		t.Helper()
		return c.get(c.post("/settings/sso", append([]string{"protocol", "saml", "metadata_xml", string(md), "default_role", "viewer"}, kv...)...).loc).body
	}
	if b := save("base_url", "ftp://wz.test/x"); !strings.Contains(b, "flash err") || !strings.Contains(b, "console address must look like") {
		t.Error("a wrong address was accepted")
	}
	if b := save(); strings.Contains(b, "flash err") || !strings.Contains(b, `name="base_url" value="http://wz.test"`) {
		t.Fatal("save without an address")
	}
	ours := c.get("/login/sso/metadata").body
	f.register(t, ours)
	f.register(t, strings.ReplaceAll(ours, "http://wz.test", "http://other.test"))

	host := map[string]string{"Host": "other.test"}
	with := func(h map[string]string, k, v string) map[string]string {
		out := map[string]string{k: v}
		for a, b := range h {
			out[a] = b
		}
		return out
	}
	signIn := func(path string, h map[string]string) resp {
		t.Helper()
		g := e.client("192.168.1.20")
		r := g.do(http.MethodGet, path, nil, h)
		if r.code != http.StatusSeeOther || !strings.HasPrefix(r.loc, "https://idp.test/sso?") {
			t.Fatalf("start: %d %s", r.code, r.loc)
		}
		return g.do(http.MethodPost, "/login/sso/saml", f.answer(t, "192.168.1.20", r.loc), with(h, "Origin", "https://idp.test"))
	}
	if r := signIn("/login/sso?next=/maps", nil); r.code != http.StatusOK || !strings.Contains(r.body, `content="0;url=/maps"`) {
		t.Fatalf("sign-in: %d %s", r.code, logs.String())
	}

	// The other service got the answer and hands it on: first its request is
	// made with its own name as Host, then the answer is given to us.
	attack := func() resp {
		t.Helper()
		g := e.client("192.168.1.66")
		r := g.do(http.MethodGet, "/login/sso?moved=1", nil, host)
		u, err := url.Parse(r.loc)
		if err != nil || u.Host != "idp.test" {
			t.Fatalf("start: %d %s", r.code, r.loc)
		}
		id := f.request(t, r.loc)
		ans := f.answer(t, "192.168.1.66", otherRequest(t, id, u.Query().Get("RelayState")))
		return g.do(http.MethodPost, "/login/sso/saml", ans, with(host, "Origin", "https://idp.test"))
	}
	if r := attack(); r.code != http.StatusUnauthorized || r.hdr.Get("Set-Cookie") != "" && strings.Contains(r.hdr.Get("Set-Cookie"), "wzsession") {
		t.Fatalf("an answer for another service signed in: %d", r.code)
	}
	if !strings.Contains(logs.String(), "http://other.test") { // refused for its address, not for something else
		t.Errorf("refused for another reason: %s", logs.String())
	}
	// from another name of the console the browser goes to the stored one
	g := e.client("192.168.1.21")
	if r := g.do(http.MethodGet, "/login/sso?next=/maps", nil, host); r.loc != "http://wz.test/login/sso?moved=1&next=%2Fmaps" {
		t.Fatalf("other name: %d %s", r.code, r.loc)
	}
	// saved from another address the stored one stays (the form holds it)
	if b := c.get("/settings/sso").body; strings.Contains(b, "check the address of the console once") {
		t.Error("asked to save an address that is stored")
	}

	// an installation from before: no address
	var raw map[string]any
	if err := e.st.GetSetting(context.Background(), "sso", &raw); err != nil {
		t.Fatal(err)
	}
	delete(raw, "base_url")
	if err := e.st.SetSetting(context.Background(), "sso", raw); err != nil {
		t.Fatal(err)
	}
	if r := signIn("/login/sso", nil); r.code != http.StatusOK {
		t.Fatalf("sign-in without a stored address: %d %s", r.code, logs.String())
	}
	if r := signIn("/login/sso", host); r.code != http.StatusOK {
		t.Fatalf("sign-in under another name without a stored address: %d", r.code)
	}
	if b := c.get("/overview").body; !strings.Contains(b, "check the address of the console once") {
		t.Error("administrators are not asked to save the address")
	}
}

// request is the ID of the request in an address of the provider.
func (f *fakeIDP) request(t *testing.T, to string) string {
	t.Helper()
	r, err := saml.NewIdpAuthnRequest(&f.idp, httptest.NewRequest(http.MethodGet, to, nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := xml.Unmarshal(r.RequestBuffer, &r.Request); err != nil {
		t.Fatal(err)
	}
	return r.Request.ID
}

// otherRequest is the address the service other.test sends its user to, with
// a request ID it chose.
func otherRequest(t *testing.T, id, relay string) string {
	t.Helper()
	u := func(p string) url.URL { return url.URL{Scheme: "http", Host: "other.test", Path: p} }
	sp := saml.ServiceProvider{EntityID: "http://other.test/login/sso/metadata", MetadataURL: u("/login/sso/metadata"), AcsURL: u("/login/sso/saml"),
		AuthnNameIDFormat: saml.UnspecifiedNameIDFormat}
	req, err := sp.MakeAuthenticationRequest("https://idp.test/sso", saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if err != nil {
		t.Fatal(err)
	}
	req.ID = id
	to, err := req.Redirect(relay, &sp)
	if err != nil {
		t.Fatal(err)
	}
	return to.String()
}

// TestDirectoryServiceAccount: when the directory refuses the service
// account nobody typed a wrong password: no address is blocked, and only the
// test page tells the details.
func TestDirectoryServiceAccount(t *testing.T) {
	e := newEnv(t)
	c, _ := e.setupAdmin("192.168.1.10")
	srv := httptest.NewTLSServer(nil)
	defer srv.Close()
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: srv.TLS.Certificates, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				b := make([]byte, 4096)
				if n, err := conn.Read(b); err != nil || n < 5 {
					return
				}
				// BindResponse: 49 invalidCredentials, "expired"
				_, _ = conn.Write([]byte{0x30, 0x13, 0x02, 0x01, b[4], 0x61, 0x0e, 0x0a, 0x01, 49, 0x04, 0x00, 0x04, 0x07, 'e', 'x', 'p', 'i', 'r', 'e', 'd'})
				_, _ = conn.Read(b)
			}(conn)
		}
	}()
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	if r := c.post("/settings/ldap", "enabled", "1", "url", "ldaps://"+l.Addr().String(), "ca_cert", ca, "bind_dn", "svc", "bind_password", "pw", "base_dn", "DC=lab",
		"user_filter", "(uid={username})", "default_role", "viewer"); strings.Contains(c.get(r.loc).body, "flash err") {
		t.Fatal("LDAP settings refused")
	}
	office := e.client("192.168.1.30")
	for i := range 7 {
		r := office.post("/login", "username", "mira", "password", "right password")
		if r.code != http.StatusServiceUnavailable || strings.Contains(r.body, "expired") || strings.Contains(r.body, "service account") {
			t.Fatalf("sign-in %d: %d %s", i, r.code, r.body)
		}
	}
	if r := office.post("/login", "username", "admin", "password", "admin password 123"); r.code != http.StatusSeeOther {
		t.Fatalf("the local administrator from the same address: %d", r.code)
	}
	if r := c.post("/settings/ldap/test", "test_user", "mira", "test_password", "x"); !strings.Contains(r.body, "service account cannot sign in") || !strings.Contains(r.body, "expired") {
		t.Error("the test does not tell why")
	}
}

// TestPasswordChangeAfterReset: the change of a user whose session ended
// meanwhile does not undo an administrator's reset.
func TestPasswordChangeAfterReset(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	u, err := e.st.CreateUser(ctx, store.NewUser{Username: "mira", Password: "first password 12", Role: store.RoleViewer})
	if err != nil {
		t.Fatal(err)
	}
	session := func() string {
		t.Helper()
		_, x, err := e.st.CreateSession(ctx, u.ID, store.StageFull, time.Hour, "192.168.1.5", "t")
		if err != nil {
			t.Fatal(err)
		}
		return x.Hash
	}
	own, other := session(), session()
	if err := e.st.SetPassword(ctx, u.ID, "own password 123", false, own); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetPassword(ctx, u.ID, "other password 1", false, other); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a session that ended: %v", err)
	}
	if err := e.st.SetPassword(ctx, u.ID, "reset password 12", true, ""); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetPassword(ctx, u.ID, "intruder password 1", false, own); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("after the reset: %v", err)
	}
	if x, err := e.st.CheckPassword(ctx, "mira", "reset password 12"); err != nil || !x.MustChangePassword {
		t.Errorf("the reset did not stay: %+v %v", x, err)
	}
}

// TestConfigPageWaitsItsTurn: the page of a configuration version compares
// only when nobody else does, and gives the place back.
func TestConfigPageWaitsItsTurn(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c, _ := e.setupAdmin("192.168.1.10")
	dev := e.device("sw", store.DeviceInput{})
	var id int64
	for i, text := range []string{"a\nb\n", "a\nc\n"} {
		var err error
		if id, err = e.st.AddConfigVersion(ctx, store.ConfigVersion{DeviceID: dev, At: e.now.Add(time.Duration(i) * time.Hour), Hash: text, Content: text, Method: "command"}, 10); err != nil {
			t.Fatal(err)
		}
	}
	page := fmt.Sprintf("/devices/%d/configs/%d", dev, id)
	release := web.HoldConfigDiff()
	got := make(chan resp, 1)
	go func() { got <- c.get(page) }()
	select {
	case r := <-got:
		t.Errorf("compared beside another comparison: %d", r.code)
	case <-time.After(300 * time.Millisecond):
	}
	release()
	for _, p := range []string{"", "?full=1", "?download=1"} {
		if p != "" {
			go func() { got <- c.get(page + p) }()
		}
		select {
		case r := <-got:
			if r.code != http.StatusOK || !strings.Contains(r.body, "c") {
				t.Errorf("%q: %d", p, r.code)
			}
		case <-time.After(20 * time.Second):
			t.Fatalf("%q: no answer", p)
		}
	}
}

// TestDeadMailboxBeforeBusyOne: one recipient that is gone for good, first in
// the list, does not make a temporary refusal of the others final.
func TestDeadMailboxBeforeBusyOne(t *testing.T) {
	e := newEnv(t)
	c, _ := e.setupAdmin("192.168.1.10")
	p := &pickySMTP{never: map[string]bool{"gone@x.test": true}, later: map[string]int{"grey@x.test": 4}}
	c.post("/settings/notifications", "smtp_host", "127.0.0.1", "smtp_port", strconv.Itoa(p.serve(t)), "smtp_security", "none", "smtp_from", "wz@x.test")
	c.post("/settings/notifications/channels", "name", "M", "kind", "email", "target", "gone@x.test, grey@x.test", "min_severity", "info")
	e.srv.NotifyRetry, e.srv.NotifyAgain = []time.Duration{time.Millisecond, time.Millisecond}, 5*time.Millisecond
	if err := e.srv.Notify(context.Background(), manyProblems(e, 1)); err != nil {
		t.Fatal(err)
	}
	e.srv.WaitNotifications()
	p.mu.Lock()
	defer p.mu.Unlock()
	if fmt.Sprint(p.got) != "map[grey@x.test:1]" {
		t.Errorf("mails: %v", p.got)
	}
}

// TestDeadNumberBeforeBusyOne is the same for text messages.
func TestDeadNumberBeforeBusyOne(t *testing.T) {
	var mu sync.Mutex
	fails, got := 4, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.FormValue("To") == "+381600000001":
			w.WriteHeader(http.StatusBadRequest)
		case fails > 0:
			fails--
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			got++
		}
	}))
	defer srv.Close()
	web.SetChannelAPIs(srv.URL)
	e := newEnv(t)
	c, _ := e.setupAdmin("192.168.1.10")
	e.srv.NotifyRetry, e.srv.NotifyAgain = []time.Duration{time.Millisecond, time.Millisecond}, 5*time.Millisecond
	c.post("/settings/notifications/channels", "name", "S", "kind", "twilio", "target", "+381600000001, +381600000002",
		"tw_sid", "AC"+strings.Repeat("a", 32), "tw_token", "tokentokentoken12", "tw_from", "+15551234567", "min_severity", "info")
	if err := e.srv.Notify(context.Background(), manyProblems(e, 1)); err != nil {
		t.Fatal(err)
	}
	e.srv.WaitNotifications()
	mu.Lock()
	defer mu.Unlock()
	if got != 1 {
		t.Errorf("the second number got %d messages", got)
	}
}

// TestGroupDeleteNamesTriggers: deleting a group deletes its triggers; the
// question before it and the audit log name them.
func TestGroupDeleteNamesTriggers(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c, _ := e.setupAdmin("192.168.1.10")
	var ids []int64
	for _, n := range []string{"Head office", "Empty"} {
		id, err := e.st.CreateGroup(ctx, n, "")
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	for _, n := range []string{"Office down", "<b>CPU</b>"} {
		if _, err := e.st.CreateTrigger(ctx, store.TriggerInput{Name: n, Kind: store.TriggerDeviceDown, Severity: store.SeverityCritical, GroupID: ids[0], Enabled: true}); err != nil {
			t.Fatal(err)
		}
	}
	b := c.get("/groups").body
	if n := strings.Count(b, "are deleted with it"); n != 1 || !strings.Contains(b, "are deleted with it: &lt;b&gt;CPU&lt;/b&gt;, Office down.") {
		t.Errorf("named %d times", n)
	}
	for _, id := range ids {
		if r := c.post(fmt.Sprintf("/groups/%d/delete", id)); r.code != http.StatusSeeOther {
			t.Fatalf("delete: %d", r.code)
		}
	}
	au, err := e.st.AuditEntries(ctx, store.AuditFilter{Query: "group.delete"})
	if err != nil || len(au) != 2 {
		t.Fatalf("audit: %v %v", au, err)
	}
	all := au[0].Detail + au[1].Detail
	for _, want := range []string{"Head office", "Office down", "CPU", "Empty", "none"} {
		if !strings.Contains(all, want) {
			t.Errorf("the audit log lacks %q: %s", want, all)
		}
	}
	if r := c.post("/groups/999/delete"); !strings.Contains(c.get(r.loc).body, "Not found") {
		t.Error("a group that does not exist")
	}
}

// TestLogLevelEmergency: "up to 0" shows emergencies only.
func TestLogLevelEmergency(t *testing.T) {
	e := newEnv(t)
	c, _ := e.setupAdmin("192.168.1.10")
	var ms []store.LogMessage
	for sev, text := range []string{"msg-zero", "msg-one"} {
		ms = append(ms, store.LogMessage{At: e.now, Source: netip.MustParseAddr("192.0.2.9"), Kind: store.LogSyslog, Facility: 1, Severity: sev, Message: text})
	}
	if err := e.st.AddLogs(context.Background(), ms); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]bool{"/logs?level=0": false, "/logs?level=1": true, "/logs": true} {
		b := c.get(path).body
		if !strings.Contains(b, "msg-zero") || strings.Contains(b, "msg-one") != want {
			t.Errorf("%s: level 1 shown %v", path, !want)
		}
	}
}

// TestUnknownSendersShown: what a flood from unknown addresses lost is told
// under Logs and in the settings.
func TestUnknownSendersShown(t *testing.T) {
	e := newEnv(t)
	c, _ := e.setupAdmin("192.168.1.10")
	e.srv.Logs = logrecv.New(e.st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	e.srv.Logs.SetClock(func() time.Time { return e.now })
	if err := e.srv.Logs.Apply(logrecv.Config{Syslog: true, SyslogHost: "127.0.0.1", Unknown: true}); err != nil {
		t.Fatal(err)
	}
	defer e.srv.Logs.Close()
	e.srv.Logs.Refresh(context.Background())
	const text = "messages from addresses that are not devices were dropped"
	for _, p := range []string{"/logs", "/settings/logs"} {
		if strings.Contains(c.get(p).body, text) {
			t.Errorf("%s: told without a flood", p)
		}
	}
	conn, err := net.Dial("udp", e.srv.Logs.Addr(false).String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for i := 0; i < 100000 && e.srv.Logs.DroppedUnknown() < 3; i++ {
		_, _ = conn.Write([]byte("<14>x: flood"))
	}
	time.Sleep(200 * time.Millisecond) // the last ones are read
	n := e.srv.Logs.DroppedUnknown()
	if _, kept, dropped, _ := e.srv.Logs.Status(); kept != logrecv.MaxUnknown || dropped != 0 {
		t.Errorf("%d kept, %d others dropped", kept, dropped)
	}
	for _, p := range []string{"/logs", "/settings/logs"} {
		if !strings.Contains(c.get(p).body, fmt.Sprintf("%d ", n)+text) {
			t.Errorf("%s: not told", p)
		}
	}
}

// TestEnrollFailuresForgotten: addresses that sent a wrong code do not stay
// in memory.
func TestEnrollFailuresForgotten(t *testing.T) {
	e := newEnv(t)
	h := e.srv.AgentHandler()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	body, _ := json.Marshal(map[string]any{"protocol": 1, "token": "WZ1-wrong", "hostname": "x"})
	for i := range 1200 {
		if i == 1100 {
			e.now = e.now.Add(2 * time.Minute)
		}
		r := httptest.NewRequest(http.MethodPost, "https://wz.test/agent/enroll", bytes.NewReader(body))
		r.RemoteAddr = fmt.Sprintf("10.1.%d.%d:5000", i/250, i%250+1)
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{PublicKey: pub}}}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Fatalf("enroll: %d %s", w.Code, w.Body)
		}
	}
	if n := e.srv.EnrollFailures(); n > 1000 {
		t.Errorf("%d addresses remembered", n)
	}
}
