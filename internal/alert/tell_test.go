package alert

import (
	"context"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/store"
)

// downOf opens a device-down problem for each name and forgets what was
// told.
func (v *evalEnv) downOf(names ...string) []int64 {
	v.t.Helper()
	var checks []int64
	for _, n := range names {
		checks = append(checks, v.check(v.device(n), store.CheckICMP, "Ping"))
	}
	v.result(store.StatusDown, nil, checks...)
	v.now = v.now.Add(time.Minute)
	v.open()
	if len(v.told) != len(names) {
		v.t.Fatalf("told %q", v.told)
	}
	v.told = nil
	return checks
}

// TestResolvedToldOnEarlyReturn: an evaluation that ends early because the
// database gives up still tells about the problems it had resolved.
func TestResolvedToldOnEarlyReturn(t *testing.T) {
	v := newEval(t)
	checks := v.downOf("a", "b")
	// the second write of an evaluation fails as when the server goes away
	v.exec(`CREATE SEQUENCE writes`)
	v.exec(`CREATE FUNCTION away() RETURNS trigger AS $$ BEGIN
		IF nextval('writes') = 2 THEN RAISE EXCEPTION 'shutting down' USING ERRCODE='57P01'; END IF; RETURN NEW; END $$ LANGUAGE plpgsql`)
	v.exec(`CREATE TRIGGER away BEFORE UPDATE OF resolved_at ON problems FOR EACH ROW EXECUTE FUNCTION away()`)
	v.result(store.StatusUp, nil, checks...)
	if err := v.e.Evaluate(bg); err == nil {
		t.Fatal("the failure was not returned")
	}
	if len(v.told) != 1 {
		t.Fatalf("told %q, want the one that was resolved", v.told)
	}
	v.want("next time", "")
	v.wantTold("both once", "resolved a: Device down", "resolved b: Device down")
}

// TestResolvedToldWhenStopping: the server is told to stop while an
// evaluation resolves problems: it finishes and tells them all.
func TestResolvedToldWhenStopping(t *testing.T) {
	v := newEval(t)
	checks := v.downOf("a", "b", "c")
	v.exec(`CREATE FUNCTION slow() RETURNS trigger AS $$ BEGIN PERFORM pg_sleep(0.5); RETURN NEW; END $$ LANGUAGE plpgsql`)
	v.exec(`CREATE TRIGGER slow BEFORE UPDATE OF resolved_at ON problems FOR EACH ROW EXECUTE FUNCTION slow()`)
	v.result(store.StatusUp, nil, checks...)
	ctx, stop := context.WithCancel(bg)
	defer stop()
	go func() {
		for range 200 { // until the first problem is being resolved
			var n int
			_ = v.st.Pool().QueryRow(bg, `SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND state='active' AND query LIKE 'UPDATE problems SET resolved_at%'`).Scan(&n)
			if n > 0 {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		stop()
	}()
	if err := v.e.Evaluate(ctx); err != nil {
		t.Fatal(err)
	}
	if ctx.Err() == nil {
		t.Fatal("the evaluation was over before the stop")
	}
	v.wantTold("stopping", "resolved a: Device down", "resolved b: Device down", "resolved c: Device down")
	v.want("nothing left", "")
}

// TestResolvedWaitsForDatabase: "resolved" that cannot be handed over
// because the database is gone is told by the next evaluation.
func TestResolvedWaitsForDatabase(t *testing.T) {
	v := newEval(t)
	gone, cancel := context.WithCancel(bg)
	cancel()
	v.e.tell(gone, []Event{{Kind: EventResolved, Problem: store.Problem{Device: "a", Title: "x"}}, {Kind: EventProblem, Problem: store.Problem{Device: "b", Title: "x"}}}, []int64{1}, v.now)
	v.wantTold("no database")
	v.want("database back", "")
	v.wantTold("database back", "resolved a: x")
}
