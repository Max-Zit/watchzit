package checks

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// plainWinRM signs in like fakeWinRM and then answers as plain says.
type plainWinRM struct {
	*fakeWinRM
	status int
	body   string
	sealed bool // the answer is sealed, as Windows does
}

func (f *plainWinRM) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rec := httptest.NewRecorder()
	f.fakeWinRM.ServeHTTP(rec, r)
	if rec.Code == http.StatusUnauthorized {
		for k, v := range rec.Header() {
			w.Header()[k] = v
		}
		w.WriteHeader(rec.Code)
		return
	}
	body := []byte(f.body)
	w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
	if f.sealed {
		srv := f.authed[r.RemoteAddr]
		// the sealed answer of fakeWinRM is thrown away, so its place in the
		// key stream is made again: this runs on the first query only
		keys := *srv
		keys.keys(f.exported)
		keys.sendSign, keys.sendSeal = keys.recvSign, keys.recvSeal
		sig, sealed := keys.seal(body)
		var b bytes.Buffer
		b.WriteString("--Encrypted Boundary\r\n\tContent-Type: application/octet-stream\r\n\x10\x00\x00\x00")
		b.Write(sig)
		b.Write(sealed)
		b.WriteString("--Encrypted Boundary--\r\n")
		body = b.Bytes()
		w.Header().Set("Content-Type", `Multipart/Encrypted;protocol="application/HTTP-SPNEGO-session-encrypted";boundary="Encrypted Boundary"`)
	}
	w.WriteHeader(f.status)
	_, _ = w.Write(body)
}

// TestWinRMPlainAnswer: over HTTP only sealed values count; faults are told
// whether they are sealed or not.
func TestWinRMPlainAnswer(t *testing.T) {
	fault := `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><s:Fault><s:Reason><s:Text xml:lang="en-US">Access is denied.</s:Text></s:Reason></s:Fault></s:Body></s:Envelope>`
	for _, c := range []struct {
		status int
		body   string
		sealed bool
		want   string
	}{
		{200, winOS, false, "without encryption"},
		{200, "", false, "without encryption"},
		{500, fault, true, "WinRM: Access is denied."},
		{500, fault, false, "WinRM: Access is denied."},
		{503, "Service Unavailable", false, "WinRM answered 503"},
	} {
		f := &plainWinRM{&fakeWinRM{t: t, password: "s3cret!", authed: map[string]*ntlmClient{}}, c.status, c.body, c.sealed}
		srv := httptest.NewServer(f)
		p, tg := winTarget(t, srv.URL, "s3cret!")
		if r := WinRM(context.Background(), p, tg); r.Up || len(r.Values) != 0 || !strings.Contains(r.Text, c.want) {
			t.Errorf("%d, sealed %v: %+v", c.status, c.sealed, r)
		}
		srv.Close()
	}
}
