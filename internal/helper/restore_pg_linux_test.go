//go:build linux

package helper

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/jackc/pgx/v5"
)

// TestRestoreDBRealPostgres runs the rollback's database restore against a
// real PostgreSQL (pg_dump, pg_restore and psql on the PATH). It needs
// WZ_TEST_PG: the URL of a scratch database the test may wipe.
func TestRestoreDBRealPostgres(t *testing.T) {
	dbURL := os.Getenv("WZ_TEST_PG")
	if dbURL == "" {
		t.Skip("WZ_TEST_PG not set")
	}
	ctx := context.Background()
	db, err := pgx.Connect(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(ctx)
	exec := func(sql string) {
		t.Helper()
		if _, err := db.Exec(ctx, sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	exec(`DROP TABLE IF EXISTS added_later, checks, devices CASCADE`)
	exec(`CREATE TABLE devices (id bigserial PRIMARY KEY, name text NOT NULL UNIQUE)`)
	exec(`CREATE TABLE checks (id bigserial PRIMARY KEY, device_id bigint NOT NULL REFERENCES devices(id) ON DELETE CASCADE)`)
	exec(`INSERT INTO devices(name) VALUES ('core'), ('edge')`)
	exec(`INSERT INTO checks(device_id) VALUES (1), (2)`)

	h := &Helper{}
	dump := filepath.Join(t.TempDir(), "db.dump")
	if err := h.dumpDB(ctx, dbURL, dump); err != nil {
		t.Fatal(err)
	}
	// the new version migrates: a new table pointing at devices, more rows
	exec(`CREATE TABLE added_later (id bigserial PRIMARY KEY, device_id bigint REFERENCES devices(id))`)
	exec(`INSERT INTO devices(name) VALUES ('new')`)
	exec(`INSERT INTO added_later(device_id) VALUES (3)`)

	// an empty or missing backup never touches the database
	empty := filepath.Join(t.TempDir(), "empty.dump")
	_ = os.WriteFile(empty, nil, 0o600)
	if err := h.restoreDB(ctx, dbURL, empty); err == nil {
		t.Fatal("restored from an empty backup")
	}
	var n int
	_ = db.QueryRow(ctx, `SELECT count(*) FROM devices`).Scan(&n)
	if n != 3 {
		t.Fatalf("an empty backup changed the database: %d devices", n)
	}

	// a cut backup (pg_restore dies mid-way) leaves the database as it was:
	// never cleaned and half filled (R7)
	full, err := os.ReadFile(dump)
	if err != nil {
		t.Fatal(err)
	}
	for _, keep := range []int{len(full) / 2, len(full) - 16} {
		cut := filepath.Join(t.TempDir(), "cut.dump")
		if err := os.WriteFile(cut, full[:keep], 0o600); err != nil {
			t.Fatal(err)
		}
		if err := h.restoreDB(ctx, dbURL, cut); err == nil {
			t.Fatalf("restored from a backup cut at %d of %d bytes", keep, len(full))
		}
		_ = db.QueryRow(ctx, `SELECT count(*) FROM devices`).Scan(&n)
		var later int
		_ = db.QueryRow(ctx, `SELECT count(*) FROM added_later`).Scan(&later)
		if n != 3 || later != 1 {
			t.Fatalf("a backup cut at %d bytes changed the database: %d devices, %d added_later rows", keep, n, later)
		}
	}

	if err := h.restoreDB(ctx, dbURL, dump); err != nil {
		t.Fatal(err)
	}
	_ = db.QueryRow(ctx, `SELECT count(*) FROM devices`).Scan(&n)
	if n != 2 {
		t.Fatalf("devices after the restore: %d", n)
	}
	var later bool
	_ = db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_tables WHERE tablename='added_later')`).Scan(&later)
	if later {
		t.Fatal("the new version's table is still there")
	}
	// the restored schema works: sequences and foreign keys are back
	exec(`INSERT INTO devices(name) VALUES ('after')`)
	if _, err := db.Exec(ctx, `INSERT INTO checks(device_id) VALUES (999)`); err == nil {
		t.Fatal("foreign key lost in the restore")
	}
	exec(`DROP TABLE IF EXISTS added_later, checks, devices CASCADE`)
}
