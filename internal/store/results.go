package store

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// SaveResults stores the outcome of runs and refreshes the affected
// devices; it returns the checks whose status changed. A result the
// database refuses is logged and left out, the others are kept.
func (s *Store) SaveResults(ctx context.Context, rs []CheckResult) ([]StatusChange, error) {
	if len(rs) == 0 {
		return nil, nil
	}
	rs = cleanResults(rs)
	slices.SortStableFunc(rs, func(a, b CheckResult) int { return cmp.Compare(a.CheckID, b.CheckID) }) // see lockChecks
	saved := &savedResults{devs: map[int64]bool{}}
	err := again(func() error { return s.saveBatch(ctx, rs, saved) })
	if isDataErr(err) {
		err = nil
		for i := range rs {
			one := again(func() error { return s.saveBatch(ctx, rs[i:i+1], saved) })
			if isDataErr(one) {
				s.log.Error("the result of a check cannot be stored", "check", rs[i].CheckID, "err", one)
				continue
			}
			if one != nil {
				err = one // the connection: the rest would fail too
				break
			}
		}
	}
	for _, x := range saved.details {
		// the results are stored: an error here would cost the caller their
		// samples and change notices, and the next run reads the tables again
		if derr := s.saveSwitchDetail(ctx, x.dev, x.d); derr != nil {
			s.log.Error("the tables of a switch check cannot be stored", "device", x.dev, "err", derr)
		}
	}
	for id := range saved.devs {
		// (as above: the next result works the status out again)
		if derr := s.RefreshDeviceStatus(ctx, id); derr != nil {
			s.log.Error("the status of a device was not worked out", "device", id, "err", derr)
		}
	}
	return saved.changes, err
}

// savedResults is what the stored results of SaveResults changed.
type savedResults struct {
	devs    map[int64]bool
	changes []StatusChange
	details []switchDetailOf
}

type switchDetailOf struct {
	dev int64
	d   *SwitchDetail
}

// saveBatch stores results in one transaction and adds them to saved: all
// or none.
func (s *Store) saveBatch(ctx context.Context, rs []CheckResult, saved *savedResults) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var devs []int64
	var changes []StatusChange
	var details []switchDetailOf
	for _, r := range rs {
		var dev int64
		var old string
		// nil Values keep the stored ones (a first counter poll has no rate yet)
		var vals []byte
		if r.Values != nil {
			vals, _ = json.Marshal(r.Values)
		}
		// "unknown" is the console's own mark, no run: what a collector still
		// has from before it is not older than the last run
		err := tx.QueryRow(ctx, `UPDATE checks c SET status=$2, last_run=CASE WHEN $2='unknown' THEN c.last_run ELSE $3::timestamptz END, last_text=$4, last_values=COALESCE($5, c.last_values),
			status_since=CASE WHEN c.status=$2 THEN c.status_since ELSE $3 END
			FROM checks o WHERE c.id=$1 AND o.id=c.id RETURNING c.device_id, o.status`, r.CheckID, r.Status, r.At, truncate(r.Text, 300), vals).Scan(&dev, &old)
		if errors.Is(err, pgx.ErrNoRows) {
			continue // deleted meanwhile
		}
		if err != nil {
			return err
		}
		if r.Path != nil {
			if err := savePath(ctx, tx, r); err != nil {
				return err
			}
		}
		devs = append(devs, dev)
		if r.Switch != nil {
			details = append(details, switchDetailOf{dev, r.Switch})
		}
		if old != r.Status {
			changes = append(changes, StatusChange{CheckID: r.CheckID, DeviceID: dev, From: old, To: r.Status, At: r.At, Text: r.Text})
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	for _, d := range devs {
		saved.devs[d] = true
	}
	saved.changes = append(saved.changes, changes...)
	saved.details = append(saved.details, details...)
	return nil
}

// cleanResults returns the results with what the database cannot hold taken
// out: a device can answer anything (Latin-1 or binary text), and a value
// can be not a number.
func cleanResults(rs []CheckResult) []CheckResult {
	out := make([]CheckResult, len(rs))
	for i, r := range rs {
		r.Text = cleanText(r.Text)
		if r.Values != nil {
			vals := make(map[string]float64, len(r.Values))
			for k, v := range r.Values {
				if !math.IsNaN(v) && !math.IsInf(v, 0) {
					vals[cleanText(k)] = v
				}
			}
			r.Values = vals
		}
		out[i] = r
	}
	return out
}

// int4 keeps a number of a device within the integer columns.
func int4(v int) int { return max(math.MinInt32, min(v, math.MaxInt32)) }

// cleanText makes s valid UTF-8 without NUL.
func cleanText(s string) string {
	return strings.ReplaceAll(strings.ToValidUTF8(s, "?"), "\x00", "")
}

// lockChecks locks the checks a condition on checks c and their devices d
// selects. Whoever changes several checks in one transaction takes them in
// the order of their ids: in different orders two transactions wait for
// each other and one of them is thrown away.
func lockChecks(ctx context.Context, tx pgx.Tx, where string, args ...any) error {
	_, err := tx.Exec(ctx, `SELECT c.id FROM checks c JOIN devices d ON d.id=c.device_id WHERE `+where+` ORDER BY c.id FOR UPDATE OF c`, args...)
	return err
}

// again runs a transaction a second time when the database ended it because
// of another one (a deadlock, a serialization failure).
func again(tx func() error) error {
	err := tx()
	var pe *pgconn.PgError
	if errors.As(err, &pe) && (pe.Code == "40P01" || pe.Code == "40001") {
		return tx()
	}
	return err
}

// isDataErr reports the database refusing the data itself (a value it
// cannot hold, a constraint, a size), not a lost connection or a timeout.
func isDataErr(err error) bool {
	if err == nil {
		return false
	}
	var pe *pgconn.PgError
	if !errors.As(err, &pe) {
		// the driver refuses a value that does not fit the column before it
		// sends anything (pgx has no type for this error)
		return strings.Contains(err.Error(), "failed to encode args[")
	}
	if len(pe.Code) != 5 {
		return false
	}
	switch pe.Code[:2] {
	case "22", "23", "54":
		return true
	}
	return false
}
