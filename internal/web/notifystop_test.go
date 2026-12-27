package web_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/alert"
	"github.com/max-zit/watchzit/internal/poller"
	"github.com/max-zit/watchzit/internal/store"
	"github.com/max-zit/watchzit/internal/web"
)

// TestStopWithBacklog: a stop does not wait until a long queue is sent; the
// rest goes out after the next start.
func TestStopWithBacklog(t *testing.T) {
	e := newEnv(t)
	c, _ := e.setupAdmin("192.168.1.10")
	var posts, after atomic.Int32
	life, stop := context.WithCancel(context.Background())
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		posts.Add(1)
		if life.Err() != nil {
			after.Add(1)
		}
		time.Sleep(time.Second)
	}))
	defer hs.Close()
	c.post("/settings/notifications/channels", "name", "h", "kind", "webhook", "target", hs.URL, "secret", "k", "min_severity", "info", "on_resolve", "1")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv, err := web.New(life, e.st, e.db, poller.New(e.st, e.db, log), log)
	if err != nil {
		t.Fatal(err)
	}
	srv.SetClock(func() time.Time { return e.now })
	var evs []alert.Event
	for range 400 {
		evs = append(evs, alert.Event{Kind: alert.EventProblem, Problem: store.Problem{Severity: "critical", Title: "x", StartedAt: e.now}})
	}
	if err := srv.Notify(context.Background(), evs); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	stop()
	srv.WaitNotifications()
	if after.Load() > 0 {
		t.Errorf("%d messages were begun after the stop", after.Load())
	}
	var left int
	if err := e.st.Pool().QueryRow(context.Background(), `SELECT count(*) FROM notify_queue`).Scan(&left); err != nil || left == 0 {
		t.Errorf("%d events wait for the next start (%v)", left, err)
	}
}
