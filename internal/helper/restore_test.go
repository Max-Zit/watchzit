package helper

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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
	case prog == "pg_restore" && len(pargs) > 0 && pargs[0] == "-l":
		os.Exit(0)
	case prog == "pg_restore":
		fmt.Print("CREATE TABLE devices (id bigint);\nCOPY devices (id) FROM stdin;\n1\n")
		if mode == "truncated" {
			fmt.Fprintln(os.Stderr, "pg_restore: error: could not read from input file: end of file")
			os.Exit(1)
		}
		fmt.Print("\\.\n")
		os.Exit(0)
	case prog == "psql":
		file := pargs[len(pargs)-1]
		b, err := os.ReadFile(file)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		mode := "-"
		if fi, err := os.Stat(file); err == nil {
			mode = fi.Mode().Perm().String()
		}
		out := "args: " + strings.Join(pargs, " ") + "\nmode: " + mode + "\n" + string(b)
		if err := os.WriteFile(record, []byte(out), 0o600); err != nil {
			os.Exit(2)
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

// A backup pg_restore cannot read to its end never reaches psql: before
// R7 the cut SQL was piped into psql, which committed a cleaned,
// half-filled database at the end of its input.
func TestRestoreDBTruncatedBackupNeverRunsPsql(t *testing.T) {
	h, dump := restoreFixture(t)
	record := fakePG(t, "truncated")
	err := h.restoreDB(context.Background(), fakeDB, dump)
	if err == nil {
		t.Fatal("a cut backup was restored")
	}
	if !strings.Contains(err.Error(), "pg_restore") || !strings.Contains(err.Error(), "not touched") {
		t.Fatalf("error: %v", err)
	}
	if _, err := os.Stat(record); err == nil {
		t.Fatal("psql ran with a cut backup")
	}
	if l := leftovers(t, h); len(l) != 0 {
		t.Fatalf("SQL file left behind: %v", l)
	}
}

func TestRestoreDBRunsCleanupAndBackupAsOneFile(t *testing.T) {
	h, dump := restoreFixture(t)
	// a file a killed run left behind is removed
	if err := os.MkdirAll(filepath.Join(h.CacheDir, "tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(h.CacheDir, "tmp", ".restore-old.sql")
	_ = os.WriteFile(stale, []byte("old"), 0o600)
	record := fakePG(t, "ok")
	if err := h.restoreDB(context.Background(), fakeDB, dump); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(record)
	if err != nil {
		t.Fatalf("psql did not run: %v", err)
	}
	got := string(b)
	for _, want := range []string{"--single-transaction", "ON_ERROR_STOP=1", "-X", "-f "} {
		if !strings.Contains(got, want) {
			t.Fatalf("psql arguments miss %q:\n%s", want, got)
		}
	}
	// the clean-up first, in the same file (same transaction), then the
	// complete backup
	ci := strings.Index(got, "DROP SCHEMA public CASCADE")
	bi := strings.Index(got, "CREATE TABLE devices")
	if ci < 0 || bi < 0 || ci > bi || !strings.Contains(got, "\\.\n") {
		t.Fatalf("SQL given to psql:\n%s", got)
	}
	if runtime.GOOS != "windows" && !strings.Contains(got, "mode: -rw-------") {
		t.Fatalf("the SQL file is readable by others:\n%s", got)
	}
	if l := leftovers(t, h); len(l) != 0 {
		t.Fatalf("SQL file left behind: %v", l)
	}
}

func TestRestoreDBEmptyBackupNeverRuns(t *testing.T) {
	h, _ := restoreFixture(t)
	record := fakePG(t, "ok")
	empty := filepath.Join(t.TempDir(), "empty.dump")
	_ = os.WriteFile(empty, nil, 0o600)
	if err := h.restoreDB(context.Background(), fakeDB, empty); err == nil {
		t.Fatal("restored from an empty backup")
	}
	if _, err := os.Stat(record); err == nil {
		t.Fatal("psql ran with an empty backup")
	}
}
