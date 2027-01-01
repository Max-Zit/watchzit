package helper

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/max-zit/watchzit/internal/update"
)

// update installs a newer signed release: download and verify the package,
// back up the database and the current program, install, and check that
// the console comes back. If it does not, the old program and the
// database backup are put back.
func (h *Helper) update(ctx context.Context, req Request, res Result) Result {
	fail := func(format string, args ...any) Result {
		res.Status, res.Message = "failed", fmt.Sprintf(format, args...)
		return res
	}
	installed := h.installedVersion(ctx)
	if !update.Newer(req.Version, installed) {
		return fail("version %s is not newer than the installed %s", req.Version, installed)
	}
	env := h.env()
	// The console names a channel, never a location: only the two fixed
	// release locations (or the administrator's own in server.env).
	source := env["WATCHZIT_UPDATE_SOURCE"]
	if source == "" {
		source = update.ChannelSource(req.Channel)
	}
	hc := &http.Client{Timeout: 10 * time.Minute}
	var m *update.Manifest
	var err error
	save := func(f update.File, path string) error {
		return update.Download(ctx, hc, source, req.Version, f, path)
	}
	if req.Upload {
		// files uploaded in the console (no internet access): checked like a
		// download, against the signed manifest
		own, oerr := h.folder()
		if oerr != nil {
			return fail("%v", oerr)
		}
		defer own.Close()
		defer func() { _ = own.RemoveAll(UploadDir) }()
		raw, rerr := h.readOwn(own, UploadDir+"/manifest.json", 1<<20)
		sig, serr := h.readOwn(own, UploadDir+"/manifest.json.sig", 4096)
		if err := errors.Join(rerr, serr); err != nil {
			return fail("the uploaded release is incomplete: %v", err)
		}
		m, err = update.Verify(raw, sig, update.TrustedKeys)
		save = func(f update.File, path string) error {
			src, err := h.openOwn(own, UploadDir+"/"+f.Name, 1<<30)
			if err != nil {
				return err
			}
			defer src.Close()
			return update.Save(io.LimitReader(src, 1<<30), f, path)
		}
	} else {
		m, _, _, err = update.Fetch(ctx, hc, source, req.Version)
	}
	if err != nil {
		return fail("%v", err)
	}
	if m.Version != req.Version {
		return fail("the release is %s, not %s", m.Version, req.Version)
	}
	format := "rpm"
	if _, err := os.Stat(h.path("/usr/bin/dpkg")); err == nil {
		format = "deb"
	}
	f := m.Find("server", format, "linux-"+runtime.GOARCH)
	if f == nil {
		return fail("the release has no %s package for linux-%s", format, runtime.GOARCH)
	}
	pkgDir := filepath.Join(h.CacheDir, "packages")
	if err := os.MkdirAll(pkgDir, 0o700); err != nil {
		return fail("%v", err)
	}
	// Backups for a rollback.
	bdir := filepath.Join(h.CacheDir, "backups")
	if err := os.MkdirAll(bdir, 0o700); err != nil {
		return fail("%v", err)
	}
	// Room first: the packages of earlier updates, what an interrupted one
	// left half written, and the backups beyond the last two.
	removeAllIn(pkgDir)
	for _, ext := range []string{".part", ".tmp"} {
		left, _ := filepath.Glob(filepath.Join(bdir, "*"+ext))
		for _, p := range left {
			_ = os.Remove(p)
		}
	}
	h.prune(bdir, keepBackups-1)
	for _, dir := range []string{h.CacheDir, h.path("/usr")} {
		if err := h.room(dir, 3*uint64(max(f.Size, 0))+spareSpace); err != nil { // #nosec G115 -- not negative
			return fail("%v; nothing was changed", err)
		}
	}
	if err := h.roomForRollback(ctx, env["WATCHZIT_DB"]); err != nil {
		return fail("%v; nothing was changed", err)
	}
	pkg := filepath.Join(pkgDir, f.Name)
	h.logf("downloading %s", f.Name)
	if err := save(*f, pkg); err != nil {
		return fail("%v", err)
	}
	stamp := time.Now().UTC().Format("20060102-150405")
	dump := filepath.Join(bdir, "watchzit-"+installed+"-"+stamp+".dump")
	h.logf("backing up the database to %s", dump)
	if err := h.backupDB(ctx, env["WATCHZIT_DB"], dump); err != nil {
		return fail("database backup failed, nothing was changed: %v", err)
	}
	if err := h.roomForRollback(ctx, env["WATCHZIT_DB"]); err != nil { // (the backup took some)
		return fail("%v; nothing was changed", err)
	}
	prevBin := filepath.Join(bdir, "watchzit-server-"+installed)
	if err := copyFile(h.path(h.Binary), prevBin, 0o700); err != nil {
		return fail("cannot keep the current program, nothing was changed: %v", err)
	}
	h.logf("installing %s", f.Name)
	// After a rollback the package database still records the new version
	// (only the program and the data went back), so a plain install of the
	// same version again would do nothing: reinstall it.
	var ierr error
	ictx, icancel := context.WithTimeout(ctx, installLimit)
	defer icancel()
	if format == "deb" {
		_, ierr = h.Run(ictx, "env", "DEBIAN_FRONTEND=noninteractive",
			"NEEDRESTART_SUSPEND=1", // it would restart this helper, whose program is being replaced
			"apt-get", "install", "--reinstall", "-y", "-q", "--allow-downgrades",
			"-o", "DPkg::Lock::Timeout=600", pkg) // the system may be installing its own updates now
	} else {
		verb := "install"
		if out, err := h.Run(ictx, "rpm", "-q", "--qf", "%{VERSION}", "watchzit-server"); err == nil && strings.TrimSpace(string(out)) == m.Version {
			verb = "reinstall"
		}
		_, ierr = h.Run(ictx, "dnf", verb, "-y", "-q", pkg)
	}
	if ierr != nil && sameFile(h.path(h.Binary), prevBin) {
		// refused before it began (another installation runs, a repository
		// is broken): the console never stopped, there is nothing to undo
		return fail("the installation failed, nothing was changed: %v", ierr)
	}
	if ierr == nil {
		_, ierr = h.Run(ictx, "systemctl", "restart", "watchzit-server")
	}
	if ierr == nil {
		ierr = h.healthy(ctx, req.Version)
	}
	if ierr == nil {
		res.Status, res.Message = "done", "WatchZit "+req.Version+" is installed"
		if dir, err := h.folder(); err == nil {
			_ = dir.Remove(FailedFile)
			_ = dir.Close()
		}
		return res
	}
	// Roll back: the previous program and the database as it was. Whatever
	// ended the installation does not end this.
	h.logf("update failed (%v); rolling back to %s", ierr, installed)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), restoreLimit)
	defer cancel()
	restoreFn := h.restoreDB
	if h.Restore != nil {
		restoreFn = h.Restore
	}
	_, _ = h.Run(ctx, "systemctl", "stop", "watchzit-server")
	res.Message = fmt.Sprintf("the update to %s failed (%v)", req.Version, ierr)
	h.rememberFailed(req.Version, res.Message)
	// The database first, which can take hours: when the computer goes down
	// meanwhile, the new program is still there with its own database, not
	// the old one with a database it does not know.
	rb := []string{}
	running := "; version " + installed + " is running again"
	if err := restoreFn(ctx, env["WATCHZIT_DB"], dump); err != nil {
		rb = append(rb, "database: "+err.Error())
		running = "; version " + installed + " was started again, but with the database of " + req.Version +
			": put back the backup " + dump + " by hand (guide: Updates)"
	}
	if err := copyFile(prevBin, h.path(h.Binary), 0o755); err != nil {
		rb = append(rb, "program: "+err.Error())
	}
	res.Status = "rolled-back"
	res.Message += running
	if len(rb) > 0 {
		res.Status = "failed"
		res.Message += "; the rollback was incomplete: " + strings.Join(rb, "; ")
	}
	// before the old version starts: it would install the same one again in
	// its next hour for updates
	h.rememberFailed(req.Version, res.Message)
	_, _ = h.Run(ctx, "systemctl", "start", "watchzit-server")
	return res
}

// rememberFailed notes a version that did not work.
func (h *Helper) rememberFailed(version, msg string) {
	note, _ := json.Marshal(FailedUpdate{Version: version, Message: msg, At: time.Now().UTC()})
	if err := h.writeFile(FailedFile, note); err != nil {
		h.logf("cannot remember the failed version: %v", err)
	}
}

// Limits of the steps of an update; together they stay below
// TimeoutStartSec of watchzit-helper.service.
const (
	dumpLimit    = 4 * time.Hour
	installLimit = time.Hour
	healthLimit  = 3 * time.Hour // the longest wait for a migration
	restoreLimit = 6 * time.Hour
)

// keepBackups is how many database backups and programs stay.
const keepBackups = 3

// spareSpace stays free during an update: PostgreSQL is usually on the same
// disk and stops when it is full.
const spareSpace = 256 << 20

// room fails when dir has less than need bytes free. A system that does not
// tell is no reason to stop.
func (h *Helper) room(dir string, need uint64) error {
	free := freeSpace
	if h.Free != nil {
		free = h.Free
	}
	n, err := free(dir)
	if err != nil || n >= need {
		return nil
	}
	return fmt.Errorf("not enough free space in %s: %d MB free, %d MB needed", dir, n>>20, need>>20)
}

// roomForRollback makes sure that a failed update can be undone: the backup
// goes back in one transaction, so until its end the database is there
// twice. Not judged when the database is on another computer or its size or
// place is not known.
func (h *Helper) roomForRollback(ctx context.Context, dbURL string) error {
	dir := h.dbFolder(dbURL)
	if dir == "" {
		return nil
	}
	sizeFn := h.dbSize
	if h.DBSize != nil {
		sizeFn = h.DBSize
	}
	size, err := sizeFn(ctx, dbURL)
	if err != nil {
		h.logf("the size of the database is not known: %v", err)
		return nil
	}
	if err := h.room(dir, size+spareSpace); err != nil {
		return fmt.Errorf("%v: going back to the installed version after a failed update needs room for the database once more", err)
	}
	return nil
}

// dbFolder is where a PostgreSQL on this computer keeps its data, "" when
// that is not known. Of several clusters the one with the most room counts:
// better no judgement than a wrong refusal.
func (h *Helper) dbFolder(dbURL string) string {
	env, err := pgEnv(dbURL)
	if err != nil {
		return ""
	}
	for _, v := range env {
		if host, ok := strings.CutPrefix(v, "PGHOST="); ok && host != "" && host != "localhost" && !strings.HasPrefix(host, "/") {
			if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
				return ""
			}
		}
	}
	free := freeSpace
	if h.Free != nil {
		free = h.Free
	}
	best, most := "", uint64(0)
	for _, p := range []string{"/var/lib/postgresql/*/*/base", "/var/lib/pgsql/data/base", "/var/lib/pgsql/*/data/base"} {
		found, _ := filepath.Glob(h.path(p))
		for _, d := range found {
			if n, err := free(d); err == nil && (best == "" || n > most) {
				best, most = d, n
			}
		}
	}
	return best
}

func (h *Helper) dbSize(ctx context.Context, dbURL string) (uint64, error) {
	env, err := pgEnv(dbURL)
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd, err := h.pgTool(ctx, env, "psql", "-X", "-A", "-t", "-c", "SELECT pg_database_size(current_database())")
	if err != nil {
		return 0, err
	}
	out, err := cmd.Output()
	if err != nil {
		return 0, fmt.Errorf("psql: %w", err)
	}
	return strconv.ParseUint(strings.TrimSpace(string(out)), 10, 64)
}

var spaceEvery = time.Second

// backupDB writes the database to path, or nothing: it stops while there is
// still room on the disk, and a part of a backup never has a name of one.
func (h *Helper) backupDB(ctx context.Context, dbURL, path string) error {
	dumpFn := h.dumpDB
	if h.Dump != nil {
		dumpFn = h.Dump
	}
	ctx, cancel := context.WithTimeout(ctx, dumpLimit)
	defer cancel()
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	t := time.NewTicker(spaceEvery)
	defer t.Stop()
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if err := h.room(filepath.Dir(path), spareSpace); err != nil {
					stop(err)
					return
				}
			}
		}
	}()
	part := path + ".part"
	err := dumpFn(ctx, dbURL, part)
	if cause := context.Cause(ctx); err != nil && cause != nil {
		err = cause
	}
	if err == nil {
		err = os.Rename(part, path)
	}
	if err != nil {
		_ = os.Remove(part)
	}
	return err
}

// sameFile tells whether two files have the same content.
func sameFile(a, b string) bool {
	sum := func(p string) (s [sha256.Size]byte, err error) {
		f, err := os.Open(p) // #nosec G304 -- fixed paths
		if err != nil {
			return s, err
		}
		defer f.Close()
		w := sha256.New()
		_, err = io.Copy(w, f)
		return [sha256.Size]byte(w.Sum(nil)), err
	}
	x, err1 := sum(a)
	y, err2 := sum(b)
	return err1 == nil && err2 == nil && x == y
}

func removeAllIn(dir string) {
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		_ = os.Remove(filepath.Join(dir, e.Name()))
	}
}

func (h *Helper) installedVersion(ctx context.Context) string {
	out, err := h.Run(ctx, h.path(h.Binary), "-version")
	if err != nil {
		return "0.0.0"
	}
	f := strings.Fields(string(out))
	if len(f) == 0 {
		return "0.0.0"
	}
	return f[len(f)-1]
}

// env reads the console's configuration file (KEY=value lines).
func (h *Helper) env() map[string]string {
	out := map[string]string{}
	f, err := os.Open(h.path(h.EnvFile)) // #nosec G304 -- the console's configuration
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if k, v, ok := strings.Cut(l, "="); ok {
			out[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return out
}

// pgParams are the parameters of a postgres:// URL the console's database
// driver and the PostgreSQL programs both know, with their variables.
var pgParams = map[string]string{"host": "PGHOST", "port": "PGPORT", "user": "PGUSER", "password": "PGPASSWORD", "dbname": "PGDATABASE",
	"passfile": "PGPASSFILE", "sslmode": "PGSSLMODE", "sslrootcert": "PGSSLROOTCERT", "sslcert": "PGSSLCERT", "sslkey": "PGSSLKEY"}

// pgEnv turns a postgres:// URL into libpq variables, so the password is
// not on a command line (other users can read those).
func pgEnv(dbURL string) ([]string, error) {
	u, err := url.Parse(dbURL)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		return nil, errors.New("WATCHZIT_DB is not a postgres:// URL")
	}
	pass, _ := u.User.Password()
	vars := map[string]string{"PGHOST": u.Hostname(), "PGPORT": u.Port(), "PGUSER": u.User.Username(), "PGPASSWORD": pass,
		"PGDATABASE": strings.TrimPrefix(u.Path, "/")}
	for k, name := range pgParams {
		if v := u.Query().Get(k); v != "" {
			vars[name] = v
		}
	}
	if vars["PGPORT"] == "" {
		vars["PGPORT"] = "5432"
	}
	env := []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	for k, v := range vars {
		env = append(env, k+"="+v)
	}
	sort.Strings(env)
	return env, nil
}

// pgTool prepares a PostgreSQL program. It runs as the console's user, not
// as root: it works on what is in the database, which a console somebody
// took over could have filled, and older versions of these programs can be
// made to run commands by that. The console's user reaches the database (it
// is the one the console connects as), but not the backups: the programs
// get those opened, as standard input or output.
func (h *Helper) pgTool(ctx context.Context, env []string, name string, args ...string) (*exec.Cmd, error) {
	cmd := pgCommand(ctx, name, args...)
	cmd.Env, cmd.WaitDelay = slices.Clone(env), 10*time.Second
	if h.DataDir == "" {
		return cmd, nil
	}
	if err := asOwner(cmd, h.DataDir); err != nil {
		return nil, err
	}
	return cmd, nil
}

func (h *Helper) dumpDB(ctx context.Context, dbURL, path string) error {
	env, err := pgEnv(dbURL)
	if err != nil {
		return err
	}
	cmd, err := h.pgTool(ctx, env, "pg_dump", "-Fc")
	if err != nil {
		return err
	}
	out, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // #nosec G304 -- our own path
	if err != nil {
		return err
	}
	var msg strings.Builder
	cmd.Stdout, cmd.Stderr = out, &msg
	err = cmd.Run()
	if err != nil {
		err = fmt.Errorf("pg_dump: %v: %s", err, lastLines(msg.String(), 3))
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	return err
}

// cleanSQL empties the console's database before the backup goes back in:
// "pg_restore --clean" only drops what is in the backup and would leave the
// tables the new version's migrations made. The objects all belong to the
// console's database user; public itself stays unless that user owns it.
// It runs inside restoreDB's transaction and has no transaction control of
// its own (the BEGIN below is PL/pgSQL's).
const cleanSQL = `\set ON_ERROR_STOP on
DO $wz$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'public' AND pg_get_userbyid(nspowner) = current_user) THEN
    EXECUTE 'DROP SCHEMA public CASCADE';
    EXECUTE 'CREATE SCHEMA public';
  ELSE
    EXECUTE 'DROP OWNED BY CURRENT_USER';
  END IF;
END
$wz$;
`

// pgCommand makes the commands of pgTool (tests replace it with fakes).
var pgCommand = exec.CommandContext

// restoreDB puts the backup back in one transaction that is committed only
// when the whole backup went in: psql gets "BEGIN;", the clean-up, then
// pg_restore's SQL straight from pg_restore (no copy on disk: a rollback
// must not need free space for it), and "COMMIT;" only after pg_restore
// ended without an error. When pg_restore fails (a damaged or cut backup)
// psql's input just ends without COMMIT: psql quits and the server rolls
// the transaction back, so the database stays as it was. ON_ERROR_STOP
// makes psql quit on the first failing statement the same way. (psql's own
// --single-transaction would commit at the end of any input, cut or not.)
func (h *Helper) restoreDB(ctx context.Context, dbURL, path string) error {
	env, err := pgEnv(dbURL)
	if err != nil {
		return err
	}
	// Never empty the database without a usable backup.
	if fi, err := os.Lstat(path); err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 {
		return fmt.Errorf("the database backup %s is missing or empty; the database was not touched", path)
	}
	list, err := h.pgTool(ctx, env, "pg_restore", "-l")
	if err != nil {
		return fmt.Errorf("the database was not touched: %v", err)
	}
	if out, err := withInput(list, path, list.CombinedOutput); err != nil {
		return fmt.Errorf("the database backup is unreadable, the database was not touched: pg_restore: %v: %s", err, lastLines(string(out), 3))
	}
	// SQL files of older versions' restores hold database contents.
	if h.CacheDir != "" {
		old, _ := filepath.Glob(filepath.Join(h.CacheDir, "tmp", ".restore-*.sql"))
		for _, o := range old {
			_ = os.Remove(o)
		}
	}

	apply, err := h.pgTool(ctx, env, "psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-f", "-")
	if err != nil {
		return fmt.Errorf("the database was not touched: %v", err)
	}
	var applyOut strings.Builder
	apply.Stdout, apply.Stderr = &applyOut, &applyOut
	in, err := apply.StdinPipe()
	if err != nil {
		return fmt.Errorf("the database was not touched: %v", err)
	}
	if err := apply.Start(); err != nil {
		return fmt.Errorf("the database was not touched: psql: %v", err)
	}
	psqlErr := func() error {
		if err := apply.Wait(); err != nil {
			return fmt.Errorf("psql: %v: %s", err, lastLines(applyOut.String(), 3))
		}
		return nil
	}
	genErr := h.streamRestoreSQL(ctx, env, path, in)
	if genErr != nil {
		// no COMMIT: psql ends at the end of its input, the server rolls back
		_ = in.Close()
		if err := psqlErr(); err != nil {
			return fmt.Errorf("the database was not changed (rolled back): %v; %v", genErr, err)
		}
		return fmt.Errorf("the database was not changed (rolled back): %v", genErr)
	}
	_, werr := io.WriteString(in, "COMMIT;\n")
	cerr := in.Close()
	if err := psqlErr(); err != nil {
		return err
	}
	if werr != nil || cerr != nil {
		// psql ended fine but never got the COMMIT: nothing was committed
		return fmt.Errorf("the database was not changed (rolled back): psql input: %v", errors.Join(werr, cerr))
	}
	return nil
}

// streamRestoreSQL writes the opening of the transaction, the clean-up and
// then the backup as SQL (pg_restore without a connection) to w, and fails
// when pg_restore did not finish.
func (h *Helper) streamRestoreSQL(ctx context.Context, env []string, path string, w io.Writer) error {
	if _, err := io.WriteString(w, "BEGIN;\n"+cleanSQL); err != nil {
		return fmt.Errorf("psql input: %v", err)
	}
	gen, err := h.pgTool(ctx, env, "pg_restore", "--no-owner", "-f", "-")
	if err != nil {
		return err
	}
	gen.Stdout = w
	var genErr strings.Builder
	gen.Stderr = &genErr
	if _, err := withInput(gen, path, func() ([]byte, error) { return nil, gen.Run() }); err != nil {
		return fmt.Errorf("pg_restore: %v: %s", err, lastLines(genErr.String(), 3))
	}
	return nil
}

// withInput runs a command with a file as its standard input.
func withInput(cmd *exec.Cmd, path string, run func() ([]byte, error)) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- our own path
	if err != nil {
		return nil, err
	}
	defer f.Close()
	cmd.Stdin = f
	return run()
}

// prune keeps the newest database backups and programs.
func (h *Helper) prune(dir string, keep int) {
	for _, prefix := range []string{"watchzit-server-", "watchzit-"} {
		ents, _ := os.ReadDir(dir)
		var names []string
		for _, e := range ents {
			n := e.Name()
			isProg := strings.HasPrefix(n, "watchzit-server-")
			if strings.HasPrefix(n, prefix) && isProg == (prefix == "watchzit-server-") {
				names = append(names, n)
			}
		}
		sort.Slice(names, func(i, j int) bool {
			a, _ := os.Stat(filepath.Join(dir, names[i]))
			b, _ := os.Stat(filepath.Join(dir, names[j]))
			return a != nil && b != nil && a.ModTime().After(b.ModTime())
		})
		for i, n := range names {
			if i >= keep {
				_ = os.Remove(filepath.Join(dir, n))
			}
		}
	}
}

// How long healthy waits for a console that does not say what it is doing,
// and between two looks (tests shorten them).
var healthWait, healthStep = 2 * time.Minute, 2 * time.Second

// healthStarts is how often the new version may begin with its database: one
// that stops and starts over is not getting there.
const healthStarts = 3

// serverInfo is what the running console says about itself.
func (h *Helper) serverInfo() (info ServerInfo, err error) {
	dir, err := h.folder()
	if err != nil {
		return info, err
	}
	defer dir.Close()
	b, err := h.readOwn(dir, ServerFile, maxRequest)
	if err != nil {
		return info, err
	}
	return info, json.Unmarshal(b, &info)
}

// healthy waits until the console of the new version answers. While it
// changes its database, which takes long when that is large, it says so.
func (h *Helper) healthy(ctx context.Context, version string) error {
	if h.Healthy != nil {
		return h.Healthy(ctx)
	}
	deadline, end := time.Now().Add(healthWait), time.Now().Add(healthLimit)
	starts := map[int64]bool{}
	hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}}} // #nosec G402 -- the local console, only checked for an answer
	var last error
	for time.Now().Before(deadline) && time.Now().Before(end) {
		info, err := h.serverInfo()
		if err == nil && info.Version == version && info.State == StateStarting {
			last = errors.New("the new version did not finish preparing its database")
			starts[info.Started.UnixNano()] = true
			if len(starts) <= healthStarts && h.serverRuns(ctx) {
				deadline = time.Now().Add(healthWait)
			}
		} else if err == nil && info.Version == version {
			u, err := info.HealthURL()
			if err == nil {
				resp, err := hc.Get(u)
				if err == nil {
					_, _ = io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
					if resp.StatusCode == http.StatusOK {
						return nil
					}
					last = fmt.Errorf("the console answered HTTP %d", resp.StatusCode)
				} else {
					last = err
				}
			}
		} else {
			last = errors.New("the new version did not start")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(healthStep):
		}
	}
	return fmt.Errorf("the console did not come back: %v", last)
}

// serverRuns tells whether the console's service is up, or about to be.
func (h *Helper) serverRuns(ctx context.Context) bool {
	out, err := h.Run(ctx, "systemctl", "show", "-p", "ActiveState", "--value", "watchzit-server")
	s := strings.TrimSpace(string(out))
	return err == nil && s != "failed" && s != "inactive"
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src) // #nosec G304 -- fixed paths
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode) // #nosec G302 G304 -- fixed paths, a program
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}
