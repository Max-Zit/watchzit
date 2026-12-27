package alert

import (
	"context"
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/store"
	"github.com/max-zit/watchzit/internal/testdb"
)

// evalEnv is an engine on a database of its own with a clock the test
// moves; told collects what was sent, as "kind device: title".
type evalEnv struct {
	t    *testing.T
	st   *store.Store
	e    *Engine
	now  time.Time
	told []string
}

var bg = context.Background()

func newEval(t *testing.T) *evalEnv {
	t.Helper()
	st, err := store.Open(bg, testdb.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if err := st.UseSecretKey(make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	v := &evalEnv{t: t, st: st, now: time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)}
	st.SetClock(func() time.Time { return v.now })
	v.restart()
	return v
}

// restart is a new engine, as after a restart of the server.
func (v *evalEnv) restart() {
	v.e = New(v.st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	v.e.SetClock(func() time.Time { return v.now })
	v.e.Notify = taking(v.st, func(ev Event) {
		v.told = append(v.told, ev.Kind+" "+ev.Problem.Device+": "+ev.Problem.Title)
	})
}

// taking is a notifier that marks the problems as told, as the console's
// does, and passes each event on.
func taking(st *store.Store, each func(Event)) func(context.Context, []Event) error {
	return func(ctx context.Context, evs []Event) error {
		var ids []int64
		for _, ev := range evs {
			ids = append(ids, ev.Problem.ID)
		}
		if err := st.MarkNotified(ctx, ids, time.Now()); err != nil {
			return err
		}
		for _, ev := range evs {
			each(ev)
		}
		return nil
	}
}

func (v *evalEnv) must(err error) {
	v.t.Helper()
	if err != nil {
		v.t.Fatal(err)
	}
}

func (v *evalEnv) exec(sql string, args ...any) {
	v.t.Helper()
	_, err := v.st.Pool().Exec(bg, sql, args...)
	v.must(err)
}

func (v *evalEnv) device(name string) int64 {
	v.t.Helper()
	id, err := v.st.CreateDevice(bg, store.DeviceInput{Name: name, Address: "10.0.0.1"})
	v.must(err)
	return id
}

func (v *evalEnv) check(dev int64, typ, name string) int64 {
	v.t.Helper()
	in := store.CheckInput{Type: typ, Name: name, IntervalS: 60}
	if typ == store.CheckTCP {
		in.Params.Port = 22
	}
	id, err := v.st.CreateCheck(bg, dev, in)
	v.must(err)
	return id
}

func (v *evalEnv) trigger(in store.TriggerInput) int64 {
	v.t.Helper()
	in.Severity, in.Enabled = store.SeverityWarning, true
	if in.CheckTypes == nil {
		in.CheckTypes = []string{}
	}
	id, err := v.st.CreateTrigger(bg, in)
	v.must(err)
	return id
}

// result stores what a run of checks gave.
func (v *evalEnv) result(status string, vals map[string]float64, checks ...int64) {
	v.t.Helper()
	for _, c := range checks {
		_, err := v.st.SaveResults(bg, []store.CheckResult{{CheckID: c, At: v.now, Status: status, Text: status, Values: vals}})
		v.must(err)
	}
}

// open evaluates and lists the open problems.
func (v *evalEnv) open() string {
	v.t.Helper()
	v.must(v.e.Evaluate(bg))
	ps, err := v.st.OpenProblems(bg)
	v.must(err)
	var out []string
	for _, p := range ps {
		s := p.Device + ": " + p.Title
		if p.Check != "" {
			s += " (" + p.Check + ")"
		}
		out = append(out, s)
	}
	slices.Sort(out)
	return strings.Join(out, ", ")
}

// pass lets time go by with an evaluation every half minute, as in a
// running server.
func (v *evalEnv) pass(d time.Duration) {
	v.t.Helper()
	for end := v.now.Add(d); v.now.Before(end); {
		v.now = v.now.Add(min(30*time.Second, end.Sub(v.now)))
		v.must(v.e.Evaluate(bg))
	}
}

func (v *evalEnv) want(when, want string) {
	v.t.Helper()
	if got := v.open(); got != want {
		v.t.Fatalf("%s: open %q, want %q", when, got, want)
	}
}

// wantTold checks what was sent since the last call.
func (v *evalEnv) wantTold(when string, want ...string) {
	v.t.Helper()
	slices.Sort(v.told)
	slices.Sort(want)
	if !slices.Equal(v.told, want) {
		v.t.Fatalf("%s: told %q, want %q", when, v.told, want)
	}
	v.told = nil
}
