package web_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/web"
)

// browserPath finds a Chromium-based browser (WATCHZIT_BROWSER overrides).
func browserPath() string {
	if p := os.Getenv("WATCHZIT_BROWSER"); p != "" {
		return p
	}
	list := []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser"}
	if runtime.GOOS == "windows" {
		list = []string{`C:\Program Files\Google\Chrome\Application\chrome.exe`, `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`}
	}
	for _, p := range list {
		if q, err := exec.LookPath(p); err == nil {
			return q
		}
	}
	return ""
}

// TestConnectInBrowser connects a FullZit on another site with the real
// pages in a headless browser: signed out and signed in (the strict
// cookie), form-action after Allow, connecting again and the end.
func TestConnectInBrowser(t *testing.T) {
	br := browserPath()
	if br == "" {
		t.Skip("no Chromium-based browser found (set WATCHZIT_BROWSER)")
	}
	e := newEnv(t)
	_, sec := e.setupAdmin("192.168.1.10")
	if err := e.st.SetSetting(context.Background(), "net_ops", web.NetOpsSettings{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	type step struct {
		Name, Info string
		OK         bool
	}
	steps, done := make(chan step, 100), make(chan bool, 10)
	var cmu sync.Mutex
	clock := func() time.Time {
		cmu.Lock()
		defer cmu.Unlock()
		return e.now
	}
	e.srv.SetClock(clock)
	e.st.SetClock(clock)
	h := e.srv.Handler()

	f := e.fullzit()
	var mu sync.Mutex // guards f and round: the two servers are different goroutines
	round := 1
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		for k, v := range rec.Header() {
			w.Header()[k] = v
		}
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
		// the driver comes from this server, so the page's own CSP stays
		if strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") && strings.Contains(rec.Body.String(), "<main") {
			_, _ = io.WriteString(w, `<script type="module" src="/drive.js"></script>`)
		}
	})
	mux.HandleFunc("/drive.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/javascript")
		http.ServeFile(w, r, filepath.Join("testdata", "connectui.js"))
	})
	mux.HandleFunc("/drive.json", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"pw": "admin password 123", "fullzit": strings.TrimPrefix(f.origin, "https://"), "round": round})
	})
	mux.HandleFunc("/drive/code", func(w http.ResponseWriter, _ *http.Request) {
		cmu.Lock() // the next code is a new one
		defer cmu.Unlock()
		e.now = e.now.Add(31 * time.Second)
		_, _ = io.WriteString(w, e.code(sec))
	})
	mux.HandleFunc("/drive/step", func(_ http.ResponseWriter, r *http.Request) {
		var s step
		_ = json.NewDecoder(r.Body).Decode(&s)
		steps <- s
	})
	mux.HandleFunc("/drive/done", func(http.ResponseWriter, *http.Request) { done <- true })
	wz := httptest.NewTLSServer(mux)
	defer wz.Close()

	// FullZit: a page that links to WatchZit, and the callback
	// (a browser may load a page twice: every attempt keeps its verifier)
	verifiers := map[string]string{}
	fz := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		follow := func(u string) {
			fmt.Fprintf(w, `<!doctype html><a id="a" href="%s">go</a><script>a.click()</script>`, strings.ReplaceAll(u, "&", "&amp;"))
		}
		start := func() {
			q := f.query().Encode()
			verifiers[f.state] = f.verifier
			follow(wz.URL + "/connect?" + q)
		}
		switch v := verifiers[r.FormValue("state")]; {
		case r.URL.Path == "/":
			start()
		case r.URL.Path == "/connect/callback" && v != "" && r.FormValue("code") != "":
			f.verifier = v
			delete(verifiers, r.FormValue("state"))
			if r.Referer() != "" {
				steps <- step{Name: "no referrer to FullZit", Info: r.Referer()}
			}
			x := httptest.NewRequest("POST", "https://wz.test/api/v1/connect/token", strings.NewReader(f.body(r.FormValue("code"))))
			x.RemoteAddr = fullzitIP + ":40000"
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, x)
			var g grant
			if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &g) != nil || g.ActionToken == "" {
				steps <- step{Name: "exchange", Info: rec.Result().Status}
				done <- true
				return
			}
			steps <- step{Name: "back in FullZit, tokens exchanged", OK: true}
			if round++; round == 2 {
				start()
			} else {
				follow(wz.URL + "/settings/fullzit")
			}
		case r.URL.Path != "/favicon.ico" && r.URL.Path != "/connect/callback":
			steps <- step{Name: "callback", Info: r.URL.Path}
			done <- true
		}
	}))
	defer fz.Close()
	u, _ := url.Parse(fz.URL)
	_, port, _ := net.SplitHostPort(u.Host)
	mu.Lock()
	f.origin = "https://localhost:" + port // another site than 127.0.0.1
	origin := f.origin
	mu.Unlock()

	profile, err := os.MkdirTemp("", "wzbrowser")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { time.Sleep(500 * time.Millisecond); _ = os.RemoveAll(profile) })
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, br, "--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check", "--disable-extensions", "--ignore-certificate-errors",
		"--window-size=1280,900", "--lang=en", "--user-data-dir="+profile, origin+"/") // #nosec G204 -- the test's own browser and server
	if err := cmd.Start(); err != nil {
		t.Fatalf("browser: %v", err)
	}
	defer func() { cancel(); _ = cmd.Wait() }()
	n := 0
	show := func(s step) {
		n++
		if s.OK {
			t.Logf("ok: %s", s.Name)
		} else {
			t.Errorf("%s: %s", s.Name, s.Info)
		}
	}
loop:
	for {
		select {
		case s := <-steps:
			show(s)
		case <-done:
			break loop
		case <-ctx.Done():
			t.Fatal("the browser did not finish in time")
		}
	}
	for len(steps) > 0 {
		show(<-steps)
	}
	if n != 12 {
		t.Errorf("%d steps", n)
	}
	if e.count(`SELECT count(*) FROM connections`) != 0 {
		t.Error("the connection is still there")
	}
}
