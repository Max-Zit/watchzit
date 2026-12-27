package web_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/alert"
	"github.com/max-zit/watchzit/internal/poller"
	"github.com/max-zit/watchzit/internal/store"
	"github.com/max-zit/watchzit/internal/web"
)

// TestResolvedWhileSending: a problem ends while its message is still on its
// way (a slow receiver): "resolved" is not lost and comes second, also for a
// channel that repeats.
func TestResolvedWhileSending(t *testing.T) {
	for _, repeat := range []string{"0", "30"} {
		e := newEnv(t)
		ctx := context.Background()
		c, _ := e.setupAdmin("192.168.1.10")
		c.post("/devices/new", "name", "router", "address", "10.0.0.1", "ping", "1")
		var mu sync.Mutex
		var got []string
		first := true
		hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var b struct{ Events []struct{ Event string } }
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &b)
			mu.Lock()
			slow := first
			first = false
			mu.Unlock()
			if slow {
				time.Sleep(1000 * time.Millisecond)
			}
			mu.Lock()
			for _, x := range b.Events {
				got = append(got, x.Event)
			}
			mu.Unlock()
		}))
		defer hs.Close()
		c.post("/settings/notifications/channels", "name", "h", "kind", "webhook", "target", hs.URL, "secret", "k", "min_severity", "info", "on_resolve", "1", "repeat_min", repeat)
		id, err := e.st.OpenProblem(ctx, store.NewProblem{Key: "t1:d1", DeviceID: 1, Severity: "critical", Title: "Device down", At: e.now})
		if err != nil {
			t.Fatal(err)
		}
		p, _ := e.st.ProblemByID(ctx, id)
		e.srv.Notify(ctx, []alert.Event{{Kind: alert.EventProblem, Problem: *p}})
		time.Sleep(300 * time.Millisecond)
		_ = e.st.ResolveProblem(ctx, id, e.now)
		p, _ = e.st.ProblemByID(ctx, id)
		e.srv.Notify(ctx, []alert.Event{{Kind: alert.EventResolved, Problem: *p}})
		e.srv.WaitNotifications()
		if len(got) != 2 || got[0] != "problem" || got[1] != "resolved" {
			t.Errorf("repeat %s: the channel heard %v, want problem, then resolved", repeat, got)
		}
	}
}

// queueEnv has a device with a problem and a webhook that answers with
// status (0: 200) and tells what it heard.
type queueEnv struct {
	*env
	t      *testing.T
	mu     sync.Mutex
	status int
	heard  []string
	posts  int
}

func newQueueEnv(t *testing.T) *queueEnv {
	q := &queueEnv{env: newEnv(t), t: t}
	c, _ := q.setupAdmin("192.168.1.10")
	c.post("/devices/new", "name", "router", "address", "10.0.0.1", "ping", "1")
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Events []struct{ Event, Title string }
		}
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &b)
		q.mu.Lock()
		defer q.mu.Unlock()
		q.posts++
		if q.status != 0 {
			w.WriteHeader(q.status)
			return
		}
		for _, x := range b.Events {
			q.heard = append(q.heard, x.Event+" "+x.Title)
		}
	}))
	t.Cleanup(hs.Close)
	c.post("/settings/notifications/channels", "name", "h", "kind", "webhook", "target", hs.URL, "secret", "k", "min_severity", "info", "on_resolve", "1")
	return q
}

func (q *queueEnv) set(status int) {
	q.mu.Lock()
	q.status, q.posts, q.heard = status, 0, nil
	q.mu.Unlock()
}

func (q *queueEnv) want(when string, want ...string) {
	q.t.Helper()
	q.mu.Lock()
	defer q.mu.Unlock()
	if !slices.Equal(q.heard, want) {
		q.t.Fatalf("%s: heard %q, want %q", when, q.heard, want)
	}
}

// problem opens a problem and tells it.
func (q *queueEnv) problem(title string) alert.Event {
	q.t.Helper()
	id, err := q.st.OpenProblem(context.Background(), store.NewProblem{Key: title, DeviceID: 1, Severity: "critical", Title: title, At: q.now})
	if err != nil {
		q.t.Fatal(err)
	}
	p, err := q.st.ProblemByID(context.Background(), id)
	if err != nil {
		q.t.Fatal(err)
	}
	return alert.Event{Kind: alert.EventProblem, Problem: *p}
}

func (q *queueEnv) waiting() (n int) {
	q.t.Helper()
	if err := q.st.Pool().QueryRow(context.Background(), `SELECT count(*) FROM notify_queue`).Scan(&n); err != nil {
		q.t.Fatal(err)
	}
	return n
}

// server is another server on the same database, as after a restart; stop
// ends it.
func (q *queueEnv) server() (srv *web.Server, stop func()) {
	q.t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	life, cancel := context.WithCancel(context.Background())
	srv, err := web.New(life, q.st, q.db, poller.New(q.st, q.db, log), log)
	if err != nil {
		q.t.Fatal(err)
	}
	srv.SetClock(func() time.Time { return q.now })
	srv.NotifyRetry = []time.Duration{time.Hour}
	return srv, func() { cancel(); srv.WaitNotifications() }
}

// TestNoticesSurviveRestart: what a stopped server could not send goes out
// after the next start, once, in order; after a day it does not.
func TestNoticesSurviveRestart(t *testing.T) {
	q := newQueueEnv(t)
	ctx := context.Background()
	first, stop := q.server()
	q.set(500)
	a, b := q.problem("A"), q.problem("B")
	if err := first.Notify(ctx, []alert.Event{a, b}); err != nil {
		t.Fatal(err)
	}
	stop()
	q.want("failed")
	if n := q.waiting(); n != 2 {
		t.Fatalf("%d events kept, want 2", n)
	}
	// B ends while nobody is there to tell it
	_ = q.st.ResolveProblem(ctx, b.Problem.ID, q.now)
	q.set(0)
	q.now = q.now.Add(2 * time.Minute)
	run := func() {
		t.Helper()
		srv, stop := q.server()
		rctx, cancel := context.WithCancel(ctx)
		go srv.RunEscalation(rctx)
		for i := 0; i < 100 && q.waiting() > 0; i++ {
			time.Sleep(20 * time.Millisecond)
		}
		over, err := q.st.UntoldResolved(ctx, q.now.Add(-time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range over {
			if err := srv.Notify(ctx, []alert.Event{{Kind: alert.EventResolved, Problem: *p}}); err != nil {
				t.Fatal(err)
			}
		}
		cancel()
		srv.WaitNotifications()
		stop()
	}
	run()
	q.want("restarted", "problem A", "resolved B")
	run()
	q.want("restarted again", "problem A", "resolved B")

	// a message of yesterday is no news
	q.set(500)
	old, stop := q.server()
	if err := old.Notify(ctx, []alert.Event{q.problem("C")}); err != nil {
		t.Fatal(err)
	}
	stop()
	q.set(0)
	q.now = q.now.Add(25 * time.Hour)
	run()
	q.want("a day later")
	if n := q.waiting(); n != 0 {
		t.Fatalf("%d events left", n)
	}
}

// TestNewNoticeWakesQueue: while a failed message waits for its next try, a
// new one is not held back: both go out at once, in order.
func TestNewNoticeWakesQueue(t *testing.T) {
	q := newQueueEnv(t)
	ctx := context.Background()
	srv, stop := q.server()
	defer stop()
	q.set(500)
	a := q.problem("A")
	_ = srv.Notify(ctx, []alert.Event{a})
	for i := 0; i < 200; i++ {
		q.mu.Lock()
		n := q.posts
		q.mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	q.set(0)
	time.Sleep(50 * time.Millisecond)
	_ = srv.Notify(ctx, []alert.Event{q.problem("B")})
	for i := 0; i < 200 && q.waiting() > 0; i++ {
		time.Sleep(20 * time.Millisecond)
	}
	q.want("woken", "problem A", "problem B")
	if p, _ := q.st.ProblemByID(ctx, a.Problem.ID); p.NotifiedAt == nil {
		t.Fatal("the problem is not marked as told")
	}
}

// TestNotifyWithoutDatabase: when the events cannot be stored, the caller
// hears it and no problem is marked as told.
func TestNotifyWithoutDatabase(t *testing.T) {
	q := newQueueEnv(t)
	ctx := context.Background()
	if _, err := q.st.Pool().Exec(ctx, `ALTER TABLE notify_queue RENAME TO gone`); err != nil {
		t.Fatal(err)
	}
	a := q.problem("A")
	if err := q.srv.Notify(ctx, []alert.Event{a}); err == nil {
		t.Fatal("no error")
	}
	if p, _ := q.st.ProblemByID(ctx, a.Problem.ID); p.NotifiedAt != nil {
		t.Fatal("marked as told")
	}
}
