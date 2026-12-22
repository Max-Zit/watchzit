package poller

import (
	"bytes"
	"context"
	"log/slog"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/store"
)

// tcpChecks adds a device with n checks.
func tcpChecks(t *testing.T, st *store.Store, name string, n int) (int64, []int64) {
	t.Helper()
	ctx := context.Background()
	dev, err := st.CreateDevice(ctx, store.DeviceInput{Name: name, Address: "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for i := range n {
		id, err := st.CreateCheck(ctx, dev, store.CheckInput{Type: store.CheckTCP, Params: store.CheckParams{Port: 1000 + i}})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	return dev, ids
}

// TestSaveResultsBadOne: a result the database refuses is logged and left
// out, the rest of its batch is stored.
func TestSaveResultsBadOne(t *testing.T) {
	ctx := context.Background()
	st, _, _, _ := snmpEnv(t)
	var log bytes.Buffer
	st.SetLogger(slog.New(slog.NewTextHandler(&log, nil)))
	dev, ids := tcpChecks(t, st, "srv", 3)
	now := time.Now()
	res := []store.CheckResult{
		{CheckID: ids[0], At: now, Status: store.StatusUp, Text: "one"},
		{CheckID: ids[1], At: now, Status: store.StatusUp, Text: "two", Path: []store.PathHop{{TTL: 1, Best: math.NaN()}}}, // no hops to store: refused
		{CheckID: ids[2], At: now, Status: store.StatusUp, Text: "three"},
	}
	changes, err := st.SaveResults(ctx, res)
	if err != nil || len(changes) != 2 {
		t.Fatalf("%d changes, %v", len(changes), err)
	}
	for i, want := range []string{"one", "", "three"} {
		if c, _ := st.CheckByID(ctx, ids[i]); c.LastText != want {
			t.Errorf("check %d: %q, want %q", i, c.LastText, want)
		}
	}
	if d, _ := st.DeviceByID(ctx, dev); d.Status != store.StatusUnknown { // one check without a result
		t.Errorf("device %s", d.Status)
	}
	if !strings.Contains(log.String(), "cannot be stored") {
		t.Errorf("the refused result is not logged: %s", &log)
	}
	// a lost connection is an error, not a bad result
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := st.SaveResults(cctx, res); err == nil {
		t.Error("no error without a connection")
	}
}

// TestSaveResultsCleaned: text that is not UTF-8 and values that are no
// numbers are cleaned, the result itself is stored.
func TestSaveResultsCleaned(t *testing.T) {
	ctx := context.Background()
	st, _, _, _ := snmpEnv(t)
	_, ids := tcpChecks(t, st, "srv", 1)
	vals := map[string]float64{"rtt": 5, "nan": math.NaN(), "inf": math.Inf(1), "a\x00b": 1}
	changes, err := st.SaveResults(ctx, []store.CheckResult{{CheckID: ids[0], At: time.Now(), Status: store.StatusDown, Text: "HTTP 500 Erreur g\xe9n\xe9rale\x00", Values: vals}})
	if err != nil || len(changes) != 1 || changes[0].Text != "HTTP 500 Erreur g?n?rale" {
		t.Fatalf("%+v, %v", changes, err)
	}
	if len(vals) != 4 {
		t.Fatal("the caller's values were changed")
	}
	var raw string
	if err := st.Pool().QueryRow(ctx, `SELECT last_values::text FROM checks WHERE id=$1`, ids[0]).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if raw != `{"ab": 1, "rtt": 5}` {
		t.Fatal(raw)
	}
	if c, _ := st.CheckByID(ctx, ids[0]); c.LastText != "HTTP 500 Erreur g?n?rale" {
		t.Fatalf("%q", c.LastText)
	}
}
