package store

import (
	"context"
	"testing"

	"github.com/max-zit/watchzit/internal/testdb"
)

// TestUpdateFrom113: the migrations of 1.14 on a database with devices,
// problems, maintenance and channels.
func TestUpdateFrom113(t *testing.T) {
	ctx := context.Background()
	s, err := Connect(ctx, testdb.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if err := migrateTx(ctx, tx, 59); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO device_groups(name) VALUES('g') ON CONFLICT DO NOTHING`,
		`INSERT INTO devices(name, address, group_id) SELECT 'a','10.0.0.1',min(id) FROM device_groups`,
		`INSERT INTO problems(key,device_id,severity,title,detail,suppressed,started_at,resolved_at,notified_at) VALUES
		 ('t1:d1',1,'critical','Device down','','maintenance',now()-interval '5 h',now()-interval '4 h',NULL),
		 ('t1:d1',1,'critical','Device down','','',now()-interval '3 h',now()-interval '2 h',now()-interval '3 h'),
		 ('t1:d1',1,'critical','Device down','','maintenance',now()-interval '1 h',NULL,NULL),
		 ('t2:d1',1,'warning','x','','',now()-interval '1 h',NULL,now()-interval '1 h')`,
		`INSERT INTO notify_channels(name,kind,target,last_error) VALUES('h','slack','x','cannot reach https://hooks.slack.com/services/T/B/KEY'),('i','slack','x','timeout')`,
	} {
		if _, err := tx.Exec(ctx, q); err != nil {
			t.Fatal(q, err)
		}
	}
	if err := migrateTx(ctx, tx, 0); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var planned, untold int
	var e1, e2 string
	_ = s.db.QueryRow(ctx, `SELECT count(*) FROM problem_planned`).Scan(&planned)
	_ = s.db.QueryRow(ctx, `SELECT count(*) FROM problems WHERE resolve_untold`).Scan(&untold)
	_ = s.db.QueryRow(ctx, `SELECT last_error FROM notify_channels WHERE name='h'`).Scan(&e1)
	_ = s.db.QueryRow(ctx, `SELECT last_error FROM notify_channels WHERE name='i'`).Scan(&e2)
	now := s.now()
	o, err := s.outages(ctx, now.AddDate(0, 0, -1), now, 0)
	if planned != 2 || untold != 0 || e1 != "" || e2 != "timeout" || err != nil || len(o[1]) < 3 {
		t.Errorf("planned %d, untold %d, errors %q %q, outages %+v, %v", planned, untold, e1, e2, o, err)
	}
}
