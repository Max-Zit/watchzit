package datasource

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"sync"
	"testing"
	"time"
)

// recDriver records how a query is run: in a transaction or not, read-only,
// committed or rolled back.
type recDriver struct {
	mu  sync.Mutex
	log []string
	// ended: SELECT @@TRANCOUNT answers 0 (the query ended the transaction)
	ended bool
}

func (d *recDriver) add(s string) {
	d.mu.Lock()
	d.log = append(d.log, s)
	d.mu.Unlock()
}

func (d *recDriver) Connect(context.Context) (driver.Conn, error) { return &recConn{d: d}, nil }
func (d *recDriver) Driver() driver.Driver                        { return nil }

type recConn struct {
	d    *recDriver
	inTx bool
}

func (c *recConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("no prepare") }
func (c *recConn) Close() error                        { return nil }
func (c *recConn) Begin() (driver.Tx, error)           { return nil, errors.New("use BeginTx") }
func (c *recConn) BeginTx(_ context.Context, o driver.TxOptions) (driver.Tx, error) {
	if o.ReadOnly {
		c.d.add("begin read-only")
	} else {
		c.d.add("begin")
	}
	c.inTx = true
	return recTx{c}, nil
}
func (c *recConn) QueryContext(_ context.Context, q string, _ []driver.NamedValue) (driver.Rows, error) {
	if q == "SELECT @@TRANCOUNT" {
		c.d.add("trancount")
		n := int64(1)
		if c.d.ended {
			n = 0
		}
		return &countRows{n: n}, nil
	}
	if c.inTx {
		c.d.add("query in tx")
	} else {
		c.d.add("query bare")
	}
	return &recRows{}, nil
}

type recTx struct{ c *recConn }

func (t recTx) Commit() error   { t.c.d.add("commit"); t.c.inTx = false; return nil }
func (t recTx) Rollback() error { t.c.d.add("rollback"); t.c.inTx = false; return nil }

type recRows struct{ done bool }

func (r *recRows) Columns() []string { return []string{"time", "value"} }
func (r *recRows) Close() error      { return nil }
func (r *recRows) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	dest[0], dest[1] = time.Unix(1700000000, 0).UTC(), int64(5)
	return nil
}

// TestSQLQueriesAreRolledBack: every SQL query runs in a transaction that is
// rolled back — read-only for PostgreSQL and MySQL, and for SQL Server
// (whose driver has no read-only transactions) a plain one, so whatever the
// query changes is undone.
func TestSQLQueriesAreRolledBack(t *testing.T) {
	old := openDB
	t.Cleanup(func() { openDB = old })
	for _, kind := range []string{Postgres, MySQL, MSSQL} {
		d := &recDriver{}
		openDB = func(Config) (*sql.DB, error) { return sql.OpenDB(d), nil }
		now := time.Now()
		ss, err := querySQL(context.Background(), Config{Kind: kind, Address: "db"}, Request{Query: "SELECT now() AS time, 5 AS value", From: now.Add(-time.Hour), To: now})
		if err != nil || len(ss) != 1 {
			t.Fatalf("%s: %v %v", kind, ss, err)
		}
		want := []string{"begin read-only", "query in tx", "rollback"}
		if kind == MSSQL {
			want = []string{"begin", "query in tx", "trancount", "rollback"}
		}
		if len(d.log) != len(want) {
			t.Fatalf("%s: %v", kind, d.log)
		}
		for i := range want {
			if d.log[i] != want[i] {
				t.Fatalf("%s: %v, want %v", kind, d.log, want)
			}
		}
	}
}

type countRows struct {
	n    int64
	done bool
}

func (r *countRows) Columns() []string { return []string{""} }
func (r *countRows) Close() error      { return nil }
func (r *countRows) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	dest[0] = r.n
	return nil
}

// TestMSSQLTxControlRefused: SQL Server queries that would end the
// always-rolled-back transaction themselves are refused; the same words in
// literals, quoted names and comments are fine.
func TestMSSQLTxControlRefused(t *testing.T) {
	bad := map[string]string{
		"SELECT 1; COMMIT":                           "COMMIT",
		"delete from t; commit tran":                 "COMMIT",
		"SELECT 1 ROLLBACK":                          "ROLLBACK",
		"begin tran; update t set a=1":               "BEGIN TRAN",
		"BEGIN TRANSACTION x":                        "BEGIN TRANSACTION",
		"BEGIN /* c */ DISTRIBUTED TRANSACTION":      "BEGIN DISTRIBUTED",
		"save\ttran s1":                              "SAVE TRAN",
		"SET IMPLICIT_TRANSACTIONS ON":               "SET IMPLICIT_TRANSACTIONS",
		"SET ANSI_NULLS, IMPLICIT_TRANSACTIONS ON":   "SET IMPLICIT_TRANSACTIONS",
		"SELECT 'a''b' AS x;COMMIT":                  "COMMIT",
		"SELECT 1 /* a /* nested */ still */ COMMIT": "COMMIT",
		"SELECT [a]]b] FROM t\nCOMMIT -- done":       "COMMIT",
	}
	for q, want := range bad {
		if got := mssqlTxControl(q); got != want {
			t.Errorf("%q: got %q, want %q", q, got, want)
		}
	}
	good := []string{
		"SELECT time, value FROM t",
		"SELECT 'COMMIT' AS a, N'rollback' AS b",
		"SELECT [commit], \"ROLLBACK\" FROM t",
		"SELECT 1 -- COMMIT\n",
		"SELECT 1 /* BEGIN TRAN /* x */ COMMIT */",
		"SELECT committed, rollback_count, begin_time, save_tranx FROM t",
		"BEGIN SELECT 1 END",
		"SELECT 'it''s; COMMIT'",
	}
	for _, q := range good {
		if got := mssqlTxControl(q); got != "" {
			t.Errorf("%q refused: %q", q, got)
		}
	}

	old := openDB
	t.Cleanup(func() { openDB = old })
	d := &recDriver{}
	openDB = func(Config) (*sql.DB, error) { return sql.OpenDB(d), nil }
	now := time.Now()
	_, err := querySQL(context.Background(), Config{Kind: MSSQL, Address: "db"}, Request{Query: "UPDATE t SET a = 1; COMMIT; SELECT 1", From: now.Add(-time.Hour), To: now})
	if err == nil || len(d.log) != 0 {
		t.Fatalf("COMMIT ran: %v %v", err, d.log)
	}
	// PostgreSQL and MySQL run read-only transactions; no word check there
	if _, err := querySQL(context.Background(), Config{Kind: Postgres, Address: "db"}, Request{Query: "SELECT 'x' AS commit", From: now.Add(-time.Hour), To: now}); err != nil {
		t.Fatal(err)
	}
}

// TestMSSQLEndedTxIsAnError: when the transaction was ended anyway (say by
// a procedure the query calls), the query fails instead of showing data.
func TestMSSQLEndedTxIsAnError(t *testing.T) {
	old := openDB
	t.Cleanup(func() { openDB = old })
	d := &recDriver{ended: true}
	openDB = func(Config) (*sql.DB, error) { return sql.OpenDB(d), nil }
	now := time.Now()
	_, err := querySQL(context.Background(), Config{Kind: MSSQL, Address: "db"}, Request{Query: "EXEC dbo.report", From: now.Add(-time.Hour), To: now})
	if err == nil {
		t.Fatalf("ended transaction not noticed: %v", d.log)
	}
}
