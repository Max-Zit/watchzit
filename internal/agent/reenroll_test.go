package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/proto"
)

// TestReenrollKeepsTheOld: a new enrollment that the server refuses leaves
// the one that works; one that works takes its place.
func TestReenrollKeepsTheOld(t *testing.T) {
	oldP, oldT := ProtectDir, TrustDir
	ProtectDir, TrustDir = func(string) error { return nil }, func(string) (string, error) { return "", nil }
	t.Cleanup(func() { ProtectDir, TrustDir = oldP, oldT })
	refuse := true
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if refuse {
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(proto.Error{Error: "the enrollment code is invalid, expired or used up"})
			return
		}
		_ = json.NewEncoder(w).Encode(proto.EnrollResponse{AgentID: "new", Device: "pc", DeviceID: 9})
	}))
	defer srv.Close()
	dir := t.TempDir()
	old := &Config{ServerURL: "https://old.example:8444", Fingerprint: strings.Repeat("ab", 32), AgentID: "old", EnrolledAt: time.Now()}
	if err := old.Save(dir); err != nil {
		t.Fatal(err)
	}
	key, err := LoadOrCreateKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	d := EnrollData{Server: srv.URL, Token: strings.Repeat("t", 32), Fingerprint: func() string { x := sha256.Sum256(srv.Certificate().Raw); return hex.EncodeToString(x[:]) }()}
	same := func(when string) {
		t.Helper()
		c, err := LoadConfig(dir)
		k, kerr := LoadOrCreateKey(dir)
		if err != nil || kerr != nil || c.AgentID != "old" || !k.Equal(key) {
			t.Fatalf("%s: %+v %v %v", when, c, err, kerr)
		}
		if left, _ := filepath.Glob(filepath.Join(dir, "*"+aside)); len(left) != 0 {
			t.Fatalf("%s: left %v", when, left)
		}
	}
	// refused at once
	if err := SetEnrollmentAside(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := Enroll(context.Background(), dir, d); err == nil {
		t.Fatal("not refused")
	}
	if !RestoreEnrollment(dir) {
		t.Fatal("not restored")
	}
	same("refused")
	// refused later by the service
	if err := SetEnrollmentAside(dir); err != nil {
		t.Fatal(err)
	}
	if err := SavePending(dir, d); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := EnrollPending(context.Background(), dir); !ok || err == nil || !strings.Contains(err.Error(), "from before stays") {
		t.Fatalf("pending: %v %v", ok, err)
	}
	same("refused later")
	// a damaged configuration is not put aside over a good one
	refuse = false
	if err := SetEnrollmentAside(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := Enroll(context.Background(), dir, d); err != nil {
		t.Fatal(err)
	}
	if c, err := LoadConfig(dir); err != nil || c.AgentID != "new" {
		t.Fatalf("new: %+v %v", c, err)
	}
	RestoreEnrollment(dir)
	if c, _ := LoadConfig(dir); c == nil || c.AgentID != "new" {
		t.Fatal("the old enrollment came back over the new one")
	}
	if err := Forget(dir); err != nil {
		t.Fatal(err)
	}
	if l, _ := os.ReadDir(dir); len(l) != 0 {
		t.Fatalf("left after forget: %v", l)
	}
}
