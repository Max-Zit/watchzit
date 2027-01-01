package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/store"
)

// TestStatusOfTwoAtOnce: a refresh of a device that had to wait for another
// one works out the status from the checks as they are then.
func TestStatusOfTwoAtOnce(t *testing.T) {
	st := open(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	dev, err := st.CreateDevice(ctx, store.DeviceInput{Name: "sw", Address: "10.0.0.1"})
	must(err)
	chk, err := st.CreateCheck(ctx, dev, store.CheckInput{Type: store.CheckICMP, IntervalS: 60})
	must(err)
	_, err = st.SaveResults(ctx, []store.CheckResult{{CheckID: chk, At: time.Now(), Status: store.StatusUp}})
	must(err)

	tx, err := st.Pool().Begin(ctx)
	must(err)
	defer tx.Rollback(ctx)
	_, err = tx.Exec(ctx, `UPDATE devices SET status='unknown' WHERE id=$1`, dev) // the other one
	must(err)
	done := make(chan error, 1)
	go func() { done <- st.RefreshDeviceStatus(ctx, dev) }()
	for waiting := false; !waiting; time.Sleep(20 * time.Millisecond) {
		must(st.Pool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock')`).Scan(&waiting))
	}
	_, err = st.Pool().Exec(ctx, `UPDATE checks SET status='down' WHERE id=$1`, chk)
	must(err)
	must(tx.Commit(ctx))
	must(<-done)
	d, err := st.DeviceByID(ctx, dev)
	must(err)
	if d.Status != store.StatusDown {
		t.Fatalf("the device is %s, its only check is down", d.Status)
	}
}
