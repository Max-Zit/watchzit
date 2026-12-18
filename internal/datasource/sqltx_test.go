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
		begin := "begin read-only"
		if kind == MSSQL {
			begin = "begin"
		}
		want := []string{begin, "query in tx", "rollback"}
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
