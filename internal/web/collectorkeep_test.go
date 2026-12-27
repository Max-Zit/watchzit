package web_test

import (
	"context"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/max-zit/watchzit/internal/poller"
	"github.com/max-zit/watchzit/internal/proto"
	"github.com/max-zit/watchzit/internal/store"
	"github.com/max-zit/watchzit/internal/tsdb"
)

func resultBatch(e *env, chk int64, series int32, seq int64) poller.RemoteResults {
	at := e.now.Add(time.Duration(seq) * time.Second)
	return poller.RemoteResults{Seq: seq, Now: e.now, Results: []poller.RemoteResult{{
		Result:  store.CheckResult{CheckID: chk, At: at, Status: "up", Text: "open", Values: map[string]float64{"response_ms": 5}},
		Samples: []tsdb.Sample{{Series: series, T: at, V: 5}}}}}
}

func storedSamples(t *testing.T, e *env) (n int) {
	if err := e.db.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := e.st.Pool().QueryRow(context.Background(), `SELECT count(*) FROM samples_hot`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestSamplesOfStoredResults: an error after the results are stored costs
// neither their samples nor the acknowledgement.
func TestSamplesOfStoredResults(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	url, _ := agentServer(t, e)
	h := newRawAgent(t, e, url)
	chk := e.site(h)
	c, err := e.st.CheckByID(ctx, chk)
	if err != nil || len(c.Series) == 0 {
		t.Fatal(err, c)
	}
	ws, _ := h.hello()
	h.send(ws, proto.TypeCollectorResults, resultBatch(e, chk, c.Series[0].ID, 1))
	if _, err := readType(ws, proto.TypeCollectorAck); err != nil {
		t.Fatal(err)
	}
	base := storedSamples(t, e)
	for _, q := range []string{`CREATE SEQUENCE boom`, `CREATE FUNCTION boom() RETURNS trigger AS $$ BEGIN IF nextval('boom')=1 THEN RAISE EXCEPTION 'gone' USING ERRCODE='57P01'; END IF; RETURN NEW; END $$ LANGUAGE plpgsql`,
		`CREATE TRIGGER boom BEFORE UPDATE OF status ON devices FOR EACH ROW EXECUTE FUNCTION boom()`} {
		if _, err := e.st.Pool().Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	h.send(ws, proto.TypeCollectorResults, resultBatch(e, chk, c.Series[0].ID, 20))
	_, err = readType(ws, proto.TypeCollectorAck)
	n := storedSamples(t, e)
	if err != nil || base != 1 || n != 2 {
		t.Errorf("acknowledged: %v; samples %d before, %d after", err, base, n)
	}
}

// TestFullDatabaseKeepsResults: while the database cannot write, results
// stay on the collector, however often it tries.
func TestFullDatabaseKeepsResults(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	url, _ := agentServer(t, e)
	h := newRawAgent(t, e, url)
	chk := e.site(h)
	c, _ := e.st.CheckByID(ctx, chk)
	for _, q := range []string{`CREATE FUNCTION full_() RETURNS trigger AS $$ BEGIN RAISE EXCEPTION 'could not extend file: No space left on device' USING ERRCODE='53100'; END $$ LANGUAGE plpgsql`,
		`CREATE TRIGGER full_ BEFORE UPDATE OF last_run ON checks FOR EACH ROW EXECUTE FUNCTION full_()`} {
		if _, err := e.st.Pool().Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	for i := 1; i <= 12; i++ {
		ws, _ := h.hello()
		h.send(ws, proto.TypeCollectorResults, resultBatch(e, chk, c.Series[0].ID, 1))
		b, err := readType(ws, proto.TypeCollectorAck)
		if err == nil {
			t.Fatalf("try %d: acknowledged %s although nothing was stored (disk full)", i, b)
		}
		if websocket.CloseStatus(err) != websocket.StatusTryAgainLater {
			t.Fatal(err)
		}
	}
}
