package web_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/alert"
	"github.com/max-zit/watchzit/internal/poller"
	"github.com/max-zit/watchzit/internal/store"
	"github.com/max-zit/watchzit/internal/web"
)

// countingHook counts posts and events; it answers 500 to the posts whose
// number (from 1) is in fail, or to all of them when failAll is set.
type countingHook struct {
	mu      sync.Mutex
	posts   int
	fail    map[int]bool
	failAll bool
	titles  []string
}

func (h *countingHook) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	h.mu.Lock()
	defer h.mu.Unlock()
	h.posts++
	if h.failAll || h.fail[h.posts] {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	var p struct {
		Events []struct {
			Title string `json:"title"`
		} `json:"events"`
	}
	_ = json.Unmarshal(body, &p)
	for _, e := range p.Events {
		h.titles = append(h.titles, e.Title)
	}
}

func (h *countingHook) state() (int, []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.posts, append([]string(nil), h.titles...)
}

func events(n int) []alert.Event {
	var out []alert.Event
	for i := range n {
		out = append(out, alert.Event{Kind: alert.EventProblem, Problem: store.Problem{Device: "d", Severity: store.SeverityWarning,
			Title: fmt.Sprintf("p%03d", i), StartedAt: time.Now()}})
	}
	return out
}

// TestNotifyPartsAndRetries: a long list goes out in parts of 50; a part
// that fails is sent again later, parts that went out are not; a problem
// resolved meanwhile is dropped; after the last try the failure is
// recorded once; a stopping server ends the pauses.
func TestNotifyPartsAndRetries(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c, _ := e.setupAdmin("192.168.1.10")
	h := &countingHook{fail: map[int]bool{2: true}}
	hs := httptest.NewServer(h)
	defer hs.Close()
	if r := c.post("/settings/notifications/channels", "name", "Hook", "kind", "webhook", "target", hs.URL, "min_severity", "info"); r.code != 303 {
		t.Fatalf("channel: %d", r.code)
	}
	e.srv.NotifyRetry = []time.Duration{10 * time.Millisecond, 10 * time.Millisecond}

	// 120 events: parts of 50, 50, 20; the second fails once
	evs := events(120)
	evs[60].Problem.ID = 987654 // no such open problem: dropped before the retry
	e.srv.Notify(ctx, evs)
	e.srv.WaitNotifications()
	posts, titles := h.state()
	if posts != 4 || len(titles) != 119 {
		t.Fatalf("posts %d, events %d (want 4, 119)", posts, len(titles))
	}
	seen := map[string]bool{}
	for _, ti := range titles {
		if seen[ti] {
			t.Fatalf("%s sent twice", ti)
		}
		seen[ti] = true
	}
	if seen["p060"] {
		t.Fatal("a problem no longer open was sent on the retry")
	}

	// always failing: three tries, one audit entry
	h.mu.Lock()
	h.failAll, h.posts, h.titles = true, 0, nil
	h.mu.Unlock()
	e.srv.Notify(ctx, events(3))
	e.srv.WaitNotifications()
	if posts, _ := h.state(); posts != 3 {
		t.Fatalf("tries: %d", posts)
	}
	au, _ := e.st.AuditEntries(ctx, store.AuditFilter{Query: "notify.failed"})
	if len(au) != 1 || !strings.Contains(au[0].Detail, "3 times") {
		t.Fatalf("audit: %+v", au)
	}
	if chans, _ := e.st.Channels(ctx); len(chans) != 1 || !strings.Contains(chans[0].LastError, "500") {
		t.Fatalf("channel error: %+v", chans)
	}

	// a stopping server does not wait out the pauses
	life, stop := context.WithCancel(ctx)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv, err := web.New(life, e.st, e.db, poller.New(e.st, e.db, log), log)
	if err != nil {
		t.Fatal(err)
	}
	srv.NotifyRetry = []time.Duration{time.Hour}
	srv.Notify(ctx, events(1))
	time.Sleep(200 * time.Millisecond)
	stop()
	done := make(chan struct{})
	go func() { srv.WaitNotifications(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the retry pause did not end with the server")
	}
}
