package web

import (
	"os"
	"testing"
)

// TestRenewalKeepsUploadedCertificate: a Let's Encrypt renewal that was
// under way when an administrator uploaded a certificate does not replace it.
func TestRenewalKeepsUploadedCertificate(t *testing.T) {
	w := &consoleTLS{dir: t.TempDir()}
	acme := CertSettings{Mode: "acme", Hostname: "wz.example.com"}
	w.cfg = acme
	was := w.current()
	upload := CertSettings{Mode: "upload", Hostname: "wz.example.com"}
	if ok, err := w.install(upload, nil, []byte("uploaded"), []byte("key")); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if ok, err := w.install(acme, &was, []byte("renewed"), []byte("key2")); ok || err != nil {
		t.Fatalf("the renewal was installed: %v", err)
	}
	if b, _ := os.ReadFile(w.certFile()); string(b) != "uploaded" {
		t.Fatalf("certificate: %s", b)
	}
	if w.reload(was) {
		t.Fatal("the renewal took over")
	}
}
