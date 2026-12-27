package helper

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestFakePG is not a test of its own: restoreDB's commands run the test
// program again with -test.run=TestFakePG, and this plays pg_restore or
// psql. Arguments after "--": mode, record file, program, its arguments.
func TestFakePG(t *testing.T) {
	args := flag.Args()
	if len(args) < 3 || args[0] != "fakepg" {
		return
	}
	mode, record, prog, pargs := args[1], args[2], args[3], args[4:]
	switch {
	case prog == "pg_dump":
		_, _ = os.Stdout.WriteString("PGDMP " + strings.Join(pargs, " "))
		if mode == "truncated" {
			fmt.Fprintln(os.Stderr, "pg_dump: error: connection lost")
			os.Exit(1)
		}
		os.Exit(0)
	case prog == "pg_restore":
		// the backup comes opened, for a user who cannot read it by its name
		if b, err := io.ReadAll(os.Stdin); err != nil || !strings.HasPrefix(string(b), "PGDMP") {
			fmt.Fprintln(os.Stderr, "pg_restore: error: input file does not appear to be a valid archive")
			os.Exit(1)
		}
		if pargs[0] == "-l" {
			os.Exit(0)
		}
		fmt.Print("CREATE TABLE devices (id bigint);\nCOPY devices (id) FROM stdin;\n1\n")
		if mode == "truncated" {
			fmt.Fprintln(os.Stderr, "pg_restore: error: could not read from input file: end of file")
			os.Exit(1)
		}
		fmt.Print("\\.\n")
		os.Exit(0)
	case prog == "psql":
		// reads its whole input, as psql does, and writes what it got
		b, err := io.ReadAll(os.Stdin)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		out := "args: " + strings.Join(pargs, " ") + "\n" + string(b)
		if err := os.WriteFile(record, []byte(out), 0o600); err != nil {
			os.Exit(2)
		}
		if mode == "psqlfail" {
			fmt.Fprintln(os.Stderr, `psql:<stdin>:12: ERROR:  relation "devices" already exists`)
			os.Exit(3)
		}
		os.Exit(0)
	}
	os.Exit(3)
}

// fakePG makes restoreDB run the fakes; psql writes what it got to the
// returned file.
func fakePG(t *testing.T, mode string) string {
	t.Helper()
	record := filepath.Join(t.TempDir(), "psql.txt")
	old := pgCommand
	pgCommand = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		a := append([]string{"-test.run=^TestFakePG$", "--", "fakepg", mode, record, name}, args...)
		return exec.CommandContext(ctx, os.Args[0], a...) // #nosec G204 -- the test program itself
	}
	t.Cleanup(func() { pgCommand = old })
	return record
}

func restoreFixture(t *testing.T) (*Helper, string) {
	t.Helper()
	root := t.TempDir()
	h := &Helper{CacheDir: filepath.Join(root, "cache")}
	dump := filepath.Join(root, "db.dump")
	if err := os.WriteFile(dump, []byte("PGDMP fake"), 0o600); err != nil {
		t.Fatal(err)
	}
	return h, dump
}

func leftovers(t *testing.T, h *Helper) []string {
	t.Helper()
	m, _ := filepath.Glob(filepath.Join(h.CacheDir, "tmp", "*"))
	return m
}

const fakeDB = "postgres://wz:pw@127.0.0.1:5432/wz?sslmode=disable"

func readRecord(t *testing.T, record string) string {
	t.Helper()
	b, err := os.ReadFile(record)
	if err != nil {
		t.Fatalf("psql did not run: %v", err)
	}
	return string(b)
}

// A backup pg_restore cannot read to its end never gets a COMMIT: psql's
// input ends inside the transaction and the server rolls it back (before
// R7 psql committed a cleaned, half-filled database at the end of its
// input).
func TestRestoreDBTruncatedBackupNoCommit(t *testing.T) {
	h, dump := restoreFixture(t)
	record := fakePG(t, "truncated")
	err := h.restoreDB(context.Background(), fakeDB, dump)
	if err == nil {
		t.Fatal("a cut backup was restored")
	}
	if !strings.Contains(err.Error(), "pg_restore") || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("error: %v", err)
	}
	got := readRecord(t, record)
	if !strings.HasPrefix(strings.SplitN(got, "\n", 2)[1], "BEGIN;\n") {
		t.Fatalf("no BEGIN first:\n%s", got)
	}
	if strings.Contains(got, "COMMIT") {
		t.Fatalf("COMMIT sent after a cut backup:\n%s", got)
	}
	if strings.Contains(got, "--single-transaction") {
		t.Fatalf("--single-transaction commits at the end of any input:\n%s", got)
	}
}

func TestRestoreDBCommitsLast(t *testing.T) {
	h, dump := restoreFixture(t)
	// a SQL file an older version's killed run left behind is removed
	if err := os.MkdirAll(filepath.Join(h.CacheDir, "tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(h.CacheDir, "tmp", ".restore-old.sql")
	_ = os.WriteFile(stale, []byte("old"), 0o600)
	record := fakePG(t, "ok")
	if err := h.restoreDB(context.Background(), fakeDB, dump); err != nil {
		t.Fatal(err)
	}
	got := readRecord(t, record)
	args, sql, _ := strings.Cut(got, "\n")
	for _, want := range []string{"-X", "-q", "ON_ERROR_STOP=1", "-f -"} {
		if !strings.Contains(args, want) {
			t.Fatalf("psql arguments miss %q: %s", want, args)
		}
	}
	if strings.Contains(args, "--single-transaction") {
		t.Fatalf("psql arguments: %s", args)
	}
	// BEGIN, the clean-up, the complete backup, COMMIT last (the clean-up
	// has no transaction control of its own: its BEGIN is PL/pgSQL)
	ci := strings.Index(sql, "DROP SCHEMA public CASCADE")
	bi := strings.Index(sql, "CREATE TABLE devices")
	if !strings.HasPrefix(sql, "BEGIN;\n") || ci < 0 || bi < 0 || ci > bi || !strings.Contains(sql, "\\.\n") || !strings.HasSuffix(sql, "\\.\nCOMMIT;\n") {
		t.Fatalf("SQL given to psql:\n%s", sql)
	}
	if strings.Count(sql, "BEGIN;") != 1 || strings.Count(sql, "COMMIT") != 1 || strings.Contains(sql, "ROLLBACK") {
		t.Fatalf("transaction control in the clean-up:\n%s", sql)
	}
	if l := leftovers(t, h); len(l) != 0 {
		t.Fatalf("SQL file left behind: %v", l)
	}
}

// psql stopping on an error (ON_ERROR_STOP) is a failed restore.
func TestRestoreDBPsqlError(t *testing.T) {
	h, dump := restoreFixture(t)
	fakePG(t, "psqlfail")
	err := h.restoreDB(context.Background(), fakeDB, dump)
	if err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("error: %v", err)
	}
}

// The backup is written by the helper; pg_dump only gets it opened. Of one
// that ended early nothing stays.
func TestDumpDB(t *testing.T) {
	h, _ := restoreFixture(t)
	fakePG(t, "ok")
	path := filepath.Join(t.TempDir(), "db.dump")
	if err := h.backupDB(context.Background(), fakeDB, path); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != "PGDMP -Fc" {
		t.Fatalf("backup %q", b)
	}
	fakePG(t, "truncated")
	bad := filepath.Join(filepath.Dir(path), "bad.dump")
	if err := h.backupDB(context.Background(), fakeDB, bad); err == nil || !strings.Contains(err.Error(), "connection lost") {
		t.Fatalf("error: %v", err)
	}
	if l, _ := filepath.Glob(bad + "*"); len(l) != 0 {
		t.Fatalf("left behind: %v", l)
	}
}

func TestRestoreDBEmptyBackupNeverRuns(t *testing.T) {
	h, _ := restoreFixture(t)
	record := fakePG(t, "ok")
	empty := filepath.Join(t.TempDir(), "empty.dump")
	_ = os.WriteFile(empty, nil, 0o600)
	if err := h.restoreDB(context.Background(), fakeDB, empty); err == nil || !strings.Contains(err.Error(), "missing or empty") {
		t.Fatal("restored from an empty backup")
	}
	if _, err := os.Stat(record); err == nil {
		t.Fatal("psql ran with an empty backup")
	}
}
