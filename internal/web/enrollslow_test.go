package web_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net/http"
	"testing"
	"time"
)

// A computer that announces an enrollment and never sends it does not hold
// its connection for ever.
func TestEnrollmentBodyHasALimit(t *testing.T) {
	if testing.Short() {
		t.Skip("waits half a minute")
	}
	t.Parallel()
	e := newEnv(t)
	url, _ := agentServer(t, e)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	c, err := tls.Dial("tcp", url[len("https://"):], &tls.Config{InsecureSkipVerify: true, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprintf(c, "%s /agent/enroll HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n{", http.MethodPost)
	_ = c.SetReadDeadline(time.Now().Add(50 * time.Second))
	if n, err := c.Read(make([]byte, 100)); n == 0 {
		t.Fatalf("no answer: %v", err)
	}
}
