package tsdb

import (
	"context"
	"io"
	"log/slog"
	"math"
	"math/rand"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/store"
	"github.com/max-zit/watchzit/internal/testdb"
)

func propDB(t *testing.T) (*DB, *store.Store) {
	ctx := context.Background()
	st, err := store.Open(ctx, testdb.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if _, err := st.Pool().Exec(ctx, `INSERT INTO devices(id,name,address) VALUES(1,'a','10.0.0.1'); INSERT INTO checks(id,device_id,type,name) VALUES(1,1,'icmp','p');
		INSERT INTO series(id,check_id,metric) VALUES(1,1,'x'),(2,1,'y')`); err != nil {
		t.Fatal(err)
	}
	return New(st.Pool(), slog.New(slog.NewTextHandler(io.Discard, nil))), st
}

func TestPropCodec(t *testing.T) {
	r := rand.New(rand.NewSource(7))
	special := []float64{0, math.Copysign(0, -1), 1e300, -1e300, 5e-324, 0.1, 0.3, 1 << 53, 1<<53 + 2, 9.99, -273.15, math.MaxFloat64, 123456789.12, 1e15 + 0.3}
	for i := range 20000 {
		n := r.Intn(200)
		ts, v, w := make([]int64, n), make([]float64, n), make([]float64, n)
		at := r.Int63n(1 << 33)
		for k := range ts {
			at += 1 + r.Int63n([]int64{1, 60, 5000, 1 << 34}[r.Intn(4)])
			ts[k] = at
			switch r.Intn(5) {
			case 0:
				v[k] = special[r.Intn(len(special))]
			case 1:
				v[k] = math.Round(r.NormFloat64()*1e4) / 100
			case 2:
				v[k] = r.NormFloat64() * 1e9
			case 3:
				v[k] = float64(r.Int63())
			default:
				if k > 0 {
					v[k] = v[k-1]
				}
			}
			w[k] = float64(r.Intn(5))
		}
		gt, c, err := Decode(Encode(ts, v, w))
		if err != nil || len(gt) != n {
			t.Fatalf("%d: %v len %d/%d", i, err, len(gt), n)
		}
		for k := range ts {
			if gt[k] != ts[k] || c[0][k] != v[k] || c[1][k] != w[k] {
				t.Fatalf("%d/%d: %v %v want %v %v", i, k, gt[k], c[0][k], ts[k], v[k])
			}
		}
	}
}

// TestPropTiers: over a leap February, a month end, and the year change, with
// gaps and out-of-order samples, every resolution has the count, sum, min
// and max of the raw samples.
func TestPropTiers(t *testing.T) {
	for _, start := range []time.Time{time.Date(2028, 2, 27, 5, 0, 0, 0, time.UTC), time.Date(2026, 12, 29, 13, 0, 0, 0, time.UTC)} {
		d, _ := propDB(t)
		ctx := context.Background()
		r := rand.New(rand.NewSource(3))
		now := start
		d.SetClock(func() time.Time { return now })
		_ = d.Maintain(ctx)
		raw := map[int64]float64{}
		end := start.AddDate(0, 0, 40)
		for at := start; at.Before(end); at = at.Add(time.Hour) {
			var s []Sample
			if r.Intn(10) > 0 {
				for m := 0; m < 3600; m += 97 + r.Intn(200) {
					ts := at.Add(time.Duration(m) * time.Second)
					v := math.Round(r.NormFloat64()*1000) / 10
					raw[ts.Unix()] = v
					s = append(s, Sample{1, ts, v})
				}
			}
			r.Shuffle(len(s), func(i, j int) { s[i], s[j] = s[j], s[i] })
			d.Add(s...)
			if err := d.Flush(ctx); err != nil {
				t.Fatal(err)
			}
			now = at.Add(time.Hour + 3*time.Minute)
			if r.Intn(4) > 0 {
				if err := d.Maintain(ctx); err != nil {
					t.Fatal(err)
				}
			}
		}
		_ = d.Maintain(ctx)
		bad := 0
		for q := 0; q < 400; q++ {
			f := start.Add(time.Duration(r.Int63n(int64(39 * 24 * time.Hour)))).Truncate(time.Hour)
			to := f.Add(time.Duration(1+r.Intn(600)) * time.Hour)
			res, err := d.Query(ctx, 1, f, to, 10+r.Intn(3000))
			if err != nil {
				t.Fatal(err)
			}
			var n, sum, wn, ws float64
			mn, mx, wmn, wmx := math.Inf(1), math.Inf(-1), math.Inf(1), math.Inf(-1)
			for _, p := range res.Points {
				n, sum, mn, mx = n+p.N, sum+p.N*p.Avg, math.Min(mn, p.Min), math.Max(mx, p.Max)
			}
			for ts, v := range raw {
				if ts >= f.Unix() && ts < to.Unix() {
					wn, ws, wmn, wmx = wn+1, ws+v, math.Min(wmn, v), math.Max(wmx, v)
				}
			}
			if n != wn || math.Abs(sum-ws) > 1e-3 || mn != wmn || mx != wmx {
				if bad++; bad < 4 {
					t.Errorf("%v..%v step %d: n %v/%v sum %v/%v min %v/%v max %v/%v", f, to, res.Step, n, wn, sum, ws, mn, wmn, mx, wmx)
				}
			}
		}
		t.Log("samples", len(raw), "bad", bad)
	}
}

// TestLateSampleRace: a late sample committed while its hour is packed.
func TestLateSampleRace(t *testing.T) {
	for _, def := range []bool{false, true} {
		d, st := propDB(t)
		ctx := context.Background()
		h := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
		now := h
		if def {
			now = h.Add(-10 * time.Hour) // no partition of its own: the default one
		}
		d.SetClock(func() time.Time { return now })
		_ = d.Maintain(ctx)
		d.Add(Sample{1, h.Add(time.Minute), 1})
		_ = d.Flush(ctx)
		now = h.Add(63 * time.Minute)
		// a collector's late sample: written, its commit a moment later
		tx, err := st.Pool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO samples_hot(series_id,ts,value) VALUES(1,$1,2)`, h.Add(59*time.Minute)); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		if def { // hold the pack between its read and its delete
			if _, err := tx.Exec(ctx, `SELECT 1 FROM samples_hot_default WHERE series_id=1 AND ts=$1 FOR UPDATE`, h.Add(time.Minute)); err != nil {
				t.Fatal(err)
			}
		}
		go func() { done <- d.compactHour(ctx, h, true) }()
		time.Sleep(500 * time.Millisecond)
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		res, _ := d.Query(ctx, 1, h, h.Add(time.Hour), 1000)
		if len(res.Points) != 2 {
			t.Errorf("default partition %v: %d of 2 committed samples left", def, len(res.Points))
		}
	}
}
