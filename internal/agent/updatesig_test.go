package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/proto"
	"github.com/max-zit/watchzit/internal/update"
)

// The agent installs only what the release key signed for its system; the
// checks come before any download (hc is nil: a download would panic).
func TestSelfUpdateNeedsSignedRelease(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	old := update.TrustedKeys
	update.TrustedKeys = []string{base64.StdEncoding.EncodeToString(pub)}
	t.Cleanup(func() { update.TrustedKeys = old })
	oldV := Version
	Version = "1.0.0"
	t.Cleanup(func() { Version = oldV })
	oldInstall := Install
	Install = func(string, string, string) error { t.Fatal("installed"); return nil }
	t.Cleanup(func() { Install = oldInstall })

	pkg := []byte("agent 2.0.0")
	sum := sha256.Sum256(pkg)
	hexSum := hex.EncodeToString(sum[:])
	platform := update.AgentPlatform(runtime.GOOS, runtime.GOARCH)
	manifest := func(version, name, sha string, size int64) []byte {
		m := update.Manifest{Product: "watchzit", Version: version, Released: time.Now().UTC(),
			Files: []update.File{{Name: name, SHA256: sha, Size: size, Kind: "agent"}}}
		b, _ := json.Marshal(m)
		return b
	}
	good := manifest("2.0.0", update.AgentFileName("2.0.0", platform), hexSum, int64(len(pkg)))
	req := func(raw []byte, sig []byte) proto.AgentUpdate {
		return proto.AgentUpdate{Version: "2.0.0", Name: "watchzit-agent-x64.msi", SHA256: hexSum, Size: int64(len(pkg)), Manifest: raw, ManifestSig: string(sig), Results: true}
	}
	tampered := append([]byte(nil), good...)
	tampered[len(tampered)-3] ^= 1
	otherPlatform := "linux-amd64"
	if platform == otherPlatform {
		otherPlatform = "windows"
	}
	a := &Agent{Dir: t.TempDir(), Cfg: &Config{ServerURL: "https://127.0.0.1:1"}, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	cases := []struct {
		name string
		u    proto.AgentUpdate
		want string
	}{
		{"no manifest (an older console or a stripped one)", req(nil, nil), "not signed"},
		{"another key", req(good, update.Sign(good, otherKey)), "not signed with a WatchZit release key"},
		{"manifest changed after signing", req(tampered, update.Sign(good, key)), "refused"},
		{"other version", req(manifest("2.0.1", update.AgentFileName("2.0.1", platform), hexSum, int64(len(pkg))), nil), "2.0.1, not 2.0.0"},
		{"other system's agent", req(manifest("2.0.0", update.AgentFileName("2.0.0", otherPlatform), hexSum, int64(len(pkg))), nil), "has no"},
		{"other checksum", req(manifest("2.0.0", update.AgentFileName("2.0.0", platform), strings.Repeat("a", 64), int64(len(pkg))), nil), "does not match"},
		{"other size", req(manifest("2.0.0", update.AgentFileName("2.0.0", platform), hexSum, 99), nil), "does not match"},
	}
	for _, c := range cases {
		u := c.u
		if u.ManifestSig == "" && u.Manifest != nil {
			u.ManifestSig = string(update.Sign(u.Manifest, key))
		}
		err := a.selfUpdate(context.Background(), (*http.Client)(nil), u)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
		if updating.Load() {
			t.Errorf("%s: left the update lock taken", c.name)
		}
	}
}
