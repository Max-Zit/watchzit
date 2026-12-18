package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeDB string

func (f fakeDB) Dump(_ context.Context, w io.Writer) error {
	_, err := io.WriteString(w, string(f))
	return err
}

func TestCreateRestore(t *testing.T) {
	for _, pass := range []string{"", "correct horse battery"} {
		src := t.TempDir()
		_ = os.WriteFile(filepath.Join(src, "secret.key"), []byte("KEY"), 0o600)
		_ = os.MkdirAll(filepath.Join(src, "tls"), 0o700)
		_ = os.WriteFile(filepath.Join(src, "tls", "agent.key"), []byte("AGENT"), 0o600)
		_ = os.MkdirAll(filepath.Join(src, "logs"), 0o700)
		_ = os.WriteFile(filepath.Join(src, "logs", "server.log"), []byte("not in a backup"), 0o600)
		big := strings.Repeat("database rows ", 20000) // several encryption chunks
		var buf bytes.Buffer
		m, err := Create(context.Background(), fakeDB(big), src, t.TempDir(), "0.11.0", pass, &buf)
		if err != nil {
			t.Fatal(err)
		}
		if len(m.Files) != 2 {
			t.Fatalf("files %v", m.Files)
		}
		if pass != "" {
			if bytes.Contains(buf.Bytes(), []byte("AGENT")) || !bytes.HasPrefix(buf.Bytes(), []byte(EncMagic)) {
				t.Fatal("not encrypted")
			}
			if _, err := Inspect(bytes.NewReader(buf.Bytes()), "wrong"); !errors.Is(err, ErrPassphrase) {
				t.Fatalf("wrong passphrase: %v", err)
			}
			var gotDB string
			_, err := Restore(context.Background(), bytes.NewReader(buf.Bytes()[:buf.Len()-100]), pass, t.TempDir(), func(_ context.Context, r io.Reader) error {
				b, err := io.ReadAll(r)
				gotDB = string(b)
				return err
			})
			if err == nil {
				t.Fatalf("a cut file restored (%d bytes of database)", len(gotDB))
			}
		}
		dst := t.TempDir()
		var gotDB string
		m2, err := Restore(context.Background(), bytes.NewReader(buf.Bytes()), pass, dst, func(_ context.Context, r io.Reader) error {
			b, err := io.ReadAll(r)
			gotDB = string(b)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		if gotDB != big || m2.ServerVersion != "0.11.0" {
			t.Fatal("database or manifest differ")
		}
		if b, _ := os.ReadFile(filepath.Join(dst, "tls", "agent.key")); string(b) != "AGENT" {
			t.Fatal("tls file not restored")
		}
		if _, err := os.Stat(filepath.Join(dst, "logs")); err == nil {
			t.Fatal("logs restored")
		}
	}
}

func TestSafeRel(t *testing.T) {
	for p, ok := range map[string]bool{"secret.key": true, "tls/agent.key": true, "web/console.crt": true,
		"../etc/passwd": false, "tls/../../x": false, "/etc/passwd": false, "logs/x": false, "tls\\x": false, "": false} {
		if safeRel(p) != ok {
			t.Errorf("safeRel(%q) = %v", p, !ok)
		}
	}
}

// TestRestoreAllOrNothing: nothing is changed until the whole backup is read
// and checked; the database goes first and the staged files follow, and the
// staging folder is gone afterwards (A10).
func TestRestoreAllOrNothing(t *testing.T) {
	src := t.TempDir()
	_ = os.WriteFile(filepath.Join(src, "secret.key"), []byte("NEW KEY"), 0o600)
	_ = os.MkdirAll(filepath.Join(src, "tls"), 0o700)
	_ = os.WriteFile(filepath.Join(src, "tls", "agent.key"), []byte("NEW AGENT"), 0o600)
	var good bytes.Buffer
	if _, err := Create(context.Background(), fakeDB("rows"), src, t.TempDir(), "1.9.0", "pass", &good); err != nil {
		t.Fatal(err)
	}
	// a backup whose last entry is refused, after the database and a file
	var bad bytes.Buffer
	gz := gzip.NewWriter(&bad)
	tw := tar.NewWriter(gz)
	raw, _ := json.Marshal(Manifest{Format: 1, Product: manifestProduct})
	now := time.Now()
	_ = addBytes(tw, manifestName, raw, now)
	_ = addBytes(tw, databaseName, []byte("rows"), now)
	_ = addBytes(tw, filesPrefix+"secret.key", []byte("NEW KEY"), now)
	_ = addBytes(tw, filesPrefix+"logs/evil", []byte("x"), now)
	_ = tw.Close()
	_ = gz.Close()

	oldFiles := func(t *testing.T) string {
		t.Helper()
		dst := t.TempDir()
		_ = os.WriteFile(filepath.Join(dst, "secret.key"), []byte("OLD KEY"), 0o600)
		_ = os.MkdirAll(filepath.Join(dst, "tls"), 0o700)
		_ = os.WriteFile(filepath.Join(dst, "tls", "agent.key"), []byte("OLD AGENT"), 0o600)
		return dst
	}
	unchanged := func(t *testing.T, dst string) {
		t.Helper()
		a, _ := os.ReadFile(filepath.Join(dst, "secret.key"))
		b, _ := os.ReadFile(filepath.Join(dst, "tls", "agent.key"))
		if string(a) != "OLD KEY" || string(b) != "OLD AGENT" {
			t.Fatalf("files changed: %q %q", a, b)
		}
	}
	noStaging := func(t *testing.T, dst string) {
		t.Helper()
		if m, _ := filepath.Glob(filepath.Join(dst, stagingPrefix+"*")); len(m) != 0 {
			t.Fatalf("staging left: %v", m)
		}
	}

	for name, c := range map[string]struct {
		data []byte
		pass string
	}{
		"cut":             {good.Bytes()[:good.Len()-100], "pass"},
		"wrong pass":      {good.Bytes(), "wrong"},
		"refused entry":   {bad.Bytes(), ""},
		"cut unencrypted": {bad.Bytes()[:bad.Len()-4], ""},
	} {
		dst := oldFiles(t)
		called := false
		_, err := Restore(context.Background(), bytes.NewReader(c.data), c.pass, dst, func(context.Context, io.Reader) error {
			called = true
			return nil
		})
		if err == nil || called {
			t.Fatalf("%s: err %v, database restored %v", name, err, called)
		}
		unchanged(t, dst)
		noStaging(t, dst)
	}

	// the database step fails: the files stay as they were
	dst := oldFiles(t)
	if _, err := Restore(context.Background(), bytes.NewReader(good.Bytes()), "pass", dst, func(_ context.Context, r io.Reader) error {
		_, _ = io.ReadAll(r)
		return errors.New("db down")
	}); err == nil || !strings.Contains(err.Error(), "db down") {
		t.Fatalf("database failure: %v", err)
	}
	unchanged(t, dst)
	noStaging(t, dst)

	// success: the database sees the whole dump before any file changes,
	// then every file is replaced
	dst = oldFiles(t)
	var gotDB string
	if _, err := Restore(context.Background(), bytes.NewReader(good.Bytes()), "pass", dst, func(_ context.Context, r io.Reader) error {
		unchanged(t, dst)
		b, err := io.ReadAll(r)
		gotDB = string(b)
		return err
	}); err != nil || gotDB != "rows" {
		t.Fatalf("restore: %v %q", err, gotDB)
	}
	a, _ := os.ReadFile(filepath.Join(dst, "secret.key"))
	b, _ := os.ReadFile(filepath.Join(dst, "tls", "agent.key"))
	if string(a) != "NEW KEY" || string(b) != "NEW AGENT" {
		t.Fatalf("files not restored: %q %q", a, b)
	}
	noStaging(t, dst)
}

// TestPruneNames: the SFTP folder may hold other files; only exact backup
// names are pruned, the oldest first.
func TestPruneNames(t *testing.T) {
	names := []string{
		"watchzit-backup-20261201-020000.wzb", "watchzit-backup-20261202-020000.wzb", "watchzit-backup-20261203-020000.wzb",
		"watchzit-backup-20261101-020000.wzb.part", "watchzit-backup-notes.txt", "watchzit-backup-.wzb",
		"watchzit-backup-20261101-020000.wzb.bak", "my-watchzit-backup-20261101-020000.wzb", "watchzit-backup-2026110-020000.wzb",
	}
	got := pruneNames(names, "watchzit-backup-", 2)
	if len(got) != 1 || got[0] != "watchzit-backup-20261201-020000.wzb" {
		t.Fatalf("pruned %q", got)
	}
	if got := pruneNames(names, "watchzit-backup-", 0); got != nil {
		t.Fatalf("keep 0 pruned %q", got)
	}
}

// TestWithin: the restore writes only inside its folders.
func TestWithin(t *testing.T) {
	base := filepath.Join(t.TempDir(), "data")
	for p, want := range map[string]bool{
		filepath.Join(base, "tls", "agent.key"):    true,
		filepath.Join(base, "..foo"):               true,
		base:                                       false,
		filepath.Join(base, ".."):                  false,
		filepath.Join(base, "..", "etc", "x"):      false,
		filepath.Join(filepath.Dir(base), "data2"): false,
	} {
		if within(base, p) != want {
			t.Errorf("within(%s, %s) = %v", base, p, !want)
		}
	}
}
