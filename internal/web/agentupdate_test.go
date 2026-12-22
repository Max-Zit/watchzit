package web_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/agent"
	"github.com/max-zit/watchzit/internal/proto"
	"github.com/max-zit/watchzit/internal/update"
)

// testReleaseKey makes a release key the console and the agent of this
// test trust (instead of the real one) and returns it.
func testReleaseKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	old := update.TrustedKeys
	update.TrustedKeys = []string{base64.StdEncoding.EncodeToString(pub)}
	t.Cleanup(func() { update.TrustedKeys = old })
	// never ask the real update source
	t.Setenv("WATCHZIT_UPDATE_SOURCE", "file://"+filepath.ToSlash(filepath.Join(t.TempDir(), "none")))
	return priv
}

// signedRelease writes release-VERSION.json and .sig, signed with key,
// listing files (name → content), into dir.
func signedRelease(t *testing.T, dir, version string, key ed25519.PrivateKey, files map[string][]byte) {
	t.Helper()
	m := update.Manifest{Product: "watchzit", Version: version, Released: time.Now().UTC()}
	for n, b := range files {
		h := sha256.Sum256(b)
		m.Files = append(m.Files, update.File{Name: n, SHA256: hex.EncodeToString(h[:]), Size: int64(len(b)), Kind: "agent"})
	}
	raw, _ := json.Marshal(m)
	p := filepath.Join(dir, "release-"+version+".json")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p+".sig", update.Sign(raw, key), 0o600); err != nil {
		t.Fatal(err)
	}
}

// thisAgent is the download name and the release name of this system's agent.
func thisAgent(version string) (string, string) {
	name := "watchzit-agent-linux-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		name = "watchzit-agent-x64.msi"
	}
	return name, update.AgentFileName(version, update.AgentPlatform(runtime.GOOS, runtime.GOARCH))
}

type updEnv struct {
	*env
	c       *client
	dl      string
	cfg     *agent.Config
	install func(path, version, logPath string) error
	mu      sync.Mutex
	got     []string
}

func (u *updEnv) installed() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]string(nil), u.got...)
}

// startUpdateEnv: a console of 9.9.9 with this system's agent in its
// downloads folder (pkg) and an enrolled agent of 9.9.8 running. prepare
// runs before the agent connects.
func startUpdateEnv(t *testing.T, pkg []byte, auto bool, prepare func(dl string)) *updEnv {
	t.Helper()
	agent.ProtectDir = func(string) error { return nil }
	e := newEnv(t)
	ctx := context.Background()
	c, _ := e.setupAdmin("192.168.1.10")
	url, fp := agentServer(t, e)
	e.srv.AgentFingerprint = fp
	e.srv.Version = "9.9.9"
	oldVersion := agent.Version
	agent.Version = "9.9.8"
	t.Cleanup(func() { agent.Version = oldVersion })
	u := &updEnv{env: e, c: c, dl: t.TempDir()}
	e.srv.DownloadsDir = u.dl
	name, _ := thisAgent("9.9.9")
	if err := os.WriteFile(filepath.Join(u.dl, name), pkg, 0o600); err != nil {
		t.Fatal(err)
	}
	if prepare != nil {
		prepare(u.dl)
	}
	oldInstall := agent.Install
	agent.Install = func(path, version, logPath string) error {
		b, _ := os.ReadFile(path)
		u.mu.Lock()
		u.got = append(u.got, version+":"+string(b))
		fn := u.install
		u.mu.Unlock()
		if fn != nil {
			return fn(path, version, logPath)
		}
		return nil
	}
	t.Cleanup(func() { agent.Install = oldInstall })
	oldRetry := agent.UpdateRetry
	agent.UpdateRetry = 0 // the next test may update again
	t.Cleanup(func() { agent.UpdateRetry = oldRetry })
	if auto {
		c.post("/agents/updates", "auto", "1")
	} else {
		c.post("/agents/updates", "auto", "")
	}
	r := c.post("/agents/tokens", "name", "Servers", "days", "7")
	d, err := agent.ParseEnrollCode(regexp.MustCompile(`WZ1-[A-Za-z0-9_-]+`).FindString(r.body))
	if err != nil {
		t.Fatal(err)
	}
	d.Server = url
	dir := t.TempDir()
	cfg, err := agent.Enroll(ctx, dir, d)
	if err != nil {
		t.Fatal(err)
	}
	u.cfg = cfg
	a := &agent.Agent{Dir: dir, Cfg: cfg, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Sample:  func(context.Context, []string) *proto.Report { return &proto.Report{Time: time.Now().UTC()} },
		Collect: func(context.Context) *proto.Inventory { return &proto.Inventory{Hostname: "pc1"} }}
	actx, cancel := context.WithCancel(ctx)
	t.Cleanup(cancel)
	go func() { _ = a.Run(actx) }()
	waitFor(t, "the agent online", func() bool {
		ai, err := e.st.DeviceAgent(ctx, cfg.DeviceID)
		return err == nil && ai.Online
	})
	return u
}

// TestAgentSelfUpdate: an agent older than the server downloads the
// server's agent over its pinned channel, checks it against the signed
// release and installs it; with automatic updates off it is left alone
// until an administrator asks.
func TestAgentSelfUpdate(t *testing.T) {
	key := testReleaseKey(t)
	pkg := []byte("the agent of 9.9.9 for this system")
	_, rel := thisAgent("9.9.9")
	u := startUpdateEnv(t, pkg, false, func(dl string) {
		signedRelease(t, dl, "9.9.9", key, map[string][]byte{rel: pkg})
	})
	c := u.c
	time.Sleep(500 * time.Millisecond)
	if len(u.installed()) != 0 {
		t.Fatal("updated although automatic updates are off")
	}
	if b := c.get("/agents").body; !strings.Contains(b, "older") || !strings.Contains(b, "9.9.9") {
		t.Fatal("the agents page does not show the older agent")
	}
	// an administrator updates all online agents now
	c.post("/agents/updates", "do", "now")
	if !strings.Contains(c.get("/agents").body, "1 agents are updating") {
		t.Fatal("no agent was asked to update")
	}
	waitFor(t, "the update installed", func() bool { return len(u.installed()) == 1 })
	if u.installed()[0] != "9.9.9:"+string(pkg) {
		t.Fatalf("installed %q", u.installed()[0])
	}
	if b := c.get("/audit").body; !strings.Contains(b, "agent.update") {
		t.Fatal("the update is not in the audit log")
	}
}

// Without a signed release of its version (a development build, no access
// to the update source) the console sends no update and says why.
func TestAgentUpdateNeedsSignedRelease(t *testing.T) {
	testReleaseKey(t)
	u := startUpdateEnv(t, []byte("unsigned agent"), true, nil)
	u.c.post("/agents/updates", "do", "now")
	if b := u.c.get("/agents").body; !strings.Contains(b, "could not be loaded") || strings.Contains(b, "agents are updating") {
		t.Fatalf("no reason shown:\n%s", b)
	}
	if !strings.Contains(u.c.get("/agents").body, "could not be loaded") {
		t.Fatal("the agents page does not say why agents are not updated")
	}
	time.Sleep(300 * time.Millisecond)
	if len(u.installed()) != 0 {
		t.Fatal("an unsigned agent was installed")
	}
}

// A release signed with another key, or one that lists another agent than
// the server has, is not sent.
func TestAgentUpdateRefusesBadRelease(t *testing.T) {
	testReleaseKey(t)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	pkg := []byte("the agent of 9.9.9")
	_, rel := thisAgent("9.9.9")
	u := startUpdateEnv(t, pkg, true, func(dl string) {
		signedRelease(t, dl, "9.9.9", other, map[string][]byte{rel: pkg}) // not a trusted key
	})
	u.c.post("/agents/updates", "do", "now")
	if b := u.c.get("/agents").body; !strings.Contains(b, "could not be loaded") {
		t.Fatalf("a release with another key was accepted:\n%s", b)
	}

	key := testReleaseKey(t)
	u2 := startUpdateEnv(t, []byte("a changed agent"), true, func(dl string) {
		signedRelease(t, dl, "9.9.9", key, map[string][]byte{rel: pkg})
	})
	u2.c.post("/agents/updates", "do", "now")
	if b := u2.c.get("/agents").body; !strings.Contains(b, "not those of the signed release") {
		t.Fatalf("a changed agent installer is not reported:\n%s", b)
	}
	time.Sleep(300 * time.Millisecond)
	if len(u.installed())+len(u2.installed()) != 0 {
		t.Fatal("a refused agent was installed")
	}
}

// An update the agent cannot install is reported back and shown on the
// Agents page and in the audit log.
func TestAgentUpdateFailureReported(t *testing.T) {
	key := testReleaseKey(t)
	pkg := []byte("the agent of 9.9.9")
	_, rel := thisAgent("9.9.9")
	u := startUpdateEnv(t, pkg, false, func(dl string) {
		signedRelease(t, dl, "9.9.9", key, map[string][]byte{rel: pkg})
	})
	u.mu.Lock()
	u.install = func(string, string, string) error { return errors.New("msiexec said no") }
	u.mu.Unlock()
	u.c.post("/agents/updates", "do", "now")
	waitFor(t, "the failure on the agents page", func() bool {
		return strings.Contains(u.c.get("/agents").body, "msiexec said no")
	})
	// the audit entry is written after the page shows the failure
	waitFor(t, "the failed update in the audit log", func() bool {
		return strings.Contains(u.c.get("/audit").body, "agent.update.failed")
	})
}

// A saved manifest of the same version that does not fit the agent
// installers (stale, say a re-signed release) is dropped and the update
// source asked again before the installers are called wrong; a copied
// manifest.json is then ignored but left where it is.
func TestAgentUpdateStaleSavedRelease(t *testing.T) {
	for _, copied := range []bool{false, true} {
		key := testReleaseKey(t)
		pkg := []byte("the agent of 9.9.9, as released")
		_, rel := thisAgent("9.9.9")
		src := t.TempDir()
		signedRelease(t, src, "9.9.9", key, map[string][]byte{rel: pkg})
		fresh, _ := os.ReadFile(filepath.Join(src, "release-9.9.9.json"))
		_ = os.Rename(filepath.Join(src, "release-9.9.9.json"), filepath.Join(src, "manifest.json"))
		_ = os.Rename(filepath.Join(src, "release-9.9.9.json.sig"), filepath.Join(src, "manifest.json.sig"))
		t.Setenv("WATCHZIT_UPDATE_SOURCE", "file://"+filepath.ToSlash(src))
		u := startUpdateEnv(t, pkg, false, func(dl string) {
			signedRelease(t, dl, "9.9.9", key, map[string][]byte{rel: []byte("an older build")})
			if copied {
				_ = os.Rename(filepath.Join(dl, "release-9.9.9.json"), filepath.Join(dl, "manifest.json"))
				_ = os.Rename(filepath.Join(dl, "release-9.9.9.json.sig"), filepath.Join(dl, "manifest.json.sig"))
			}
		})
		u.c.post("/agents/updates", "do", "now")
		waitFor(t, "the update installed", func() bool { return len(u.installed()) == 1 })
		if b := u.c.get("/agents").body; strings.Contains(b, "not those of the signed release") {
			t.Fatalf("copied %v: mismatch still reported", copied)
		}
		kept, _ := os.ReadFile(filepath.Join(u.dl, "release-9.9.9.json"))
		if string(kept) != string(fresh) {
			t.Fatalf("copied %v: the saved release was not replaced", copied)
		}
		if _, err := os.Stat(filepath.Join(u.dl, "manifest.json")); copied && err != nil {
			t.Fatal("the copied manifest.json was removed")
		}
	}
}

// A mismatch is reported only while it lasts: once the installer is the
// released one again, updates are signed and the Agents page is clear.
func TestAgentUpdateMismatchClears(t *testing.T) {
	key := testReleaseKey(t)
	pkg := []byte("the agent of 9.9.9")
	_, rel := thisAgent("9.9.9")
	name, _ := thisAgent("9.9.9")
	u := startUpdateEnv(t, []byte("a changed agent"), true, func(dl string) {
		signedRelease(t, dl, "9.9.9", key, map[string][]byte{rel: pkg})
	})
	u.c.post("/agents/updates", "do", "now")
	if b := u.c.get("/agents").body; !strings.Contains(b, "not those of the signed release") {
		t.Fatalf("a changed agent installer is not reported:\n%s", b)
	}
	if err := os.WriteFile(filepath.Join(u.dl, name), pkg, 0o600); err != nil {
		t.Fatal(err)
	}
	u.c.post("/agents/updates", "do", "now")
	waitFor(t, "the update installed", func() bool { return len(u.installed()) == 1 })
	if b := u.c.get("/agents").body; strings.Contains(b, "not those of the signed release") {
		t.Fatal("the mismatch is still reported")
	}
}
