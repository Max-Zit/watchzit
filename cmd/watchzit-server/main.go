// watchzit-server is the WatchZit server: it polls the devices, stores the
// measurements and serves the management console.
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	embeddedpostgres "github.com/fergusstrange/embedded-postgres"

	"github.com/max-zit/watchzit/internal/alert"
	"github.com/max-zit/watchzit/internal/auth"
	"github.com/max-zit/watchzit/internal/backup"
	"github.com/max-zit/watchzit/internal/flow"
	"github.com/max-zit/watchzit/internal/helper"
	"github.com/max-zit/watchzit/internal/launch"
	"github.com/max-zit/watchzit/internal/logfile"
	"github.com/max-zit/watchzit/internal/logrecv"
	"github.com/max-zit/watchzit/internal/netacl"
	"github.com/max-zit/watchzit/internal/poller"
	"github.com/max-zit/watchzit/internal/safe"
	"github.com/max-zit/watchzit/internal/store"
	"github.com/max-zit/watchzit/internal/tlsutil"
	"github.com/max-zit/watchzit/internal/tsdb"
	"github.com/max-zit/watchzit/internal/web"
)

var version = "dev"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func defaultDataDir() string {
	if runtime.GOOS == "windows" {
		if p := os.Getenv("ProgramData"); p != "" {
			return filepath.Join(p, "WatchZit")
		}
	}
	return "/var/lib/watchzit"
}

func run() error {
	dataDir := flag.String("data-dir", env("WATCHZIT_DATA", defaultDataDir()), "data directory (certificates, secret key, logs)")
	dbURL := flag.String("db", os.Getenv("WATCHZIT_DB"), "PostgreSQL URL, e.g. postgres://watchzit:…@localhost/watchzit")
	devDB := flag.Bool("dev-embedded-db", false, "start a private PostgreSQL in the data directory (development and evaluation only)")
	mgmtListen := flag.String("mgmt-listen", "", "console address; overrides the saved setting (e.g. 127.0.0.1:8443)")
	agentListen := flag.String("agent-listen", "", "agent endpoint address; overrides the saved setting (e.g. :8444)")
	syslogListen := flag.String("syslog-listen", os.Getenv("WATCHZIT_SYSLOG_LISTEN"), "receive syslog on this UDP address (e.g. :514); with any of the -*-listen receiver options, they alone decide which receivers run and where")
	trapListen := flag.String("trap-listen", os.Getenv("WATCHZIT_TRAP_LISTEN"), "receive SNMP traps on this UDP address (e.g. :162)")
	netflowListen := flag.String("netflow-listen", os.Getenv("WATCHZIT_NETFLOW_LISTEN"), "receive NetFlow and IPFIX on this UDP address (e.g. :2055)")
	sflowListen := flag.String("sflow-listen", os.Getenv("WATCHZIT_SFLOW_LISTEN"), "receive sFlow on this UDP address (e.g. :6343)")
	devHTTP := flag.String("dev-http", "", "also serve the console over plain HTTP on this loopback address (development only)")
	devNo2FA := flag.Bool("dev-no-2fa", false, "sign in with the password only (development only, needs --dev-embedded-db; shown as a warning and audited)")
	resetACL := flag.Bool("reset-allowlist", false, "allow the console again from the private networks (10/8, 172.16/12, 192.168/16, fc00::/7) and exit")
	unblock := flag.String("unblock-ip", "", "lift the sign-in block of an address (or \"all\") and exit")
	resetPass := flag.String("reset-password", "", "set a new console password for a user (read from standard input), lift all sign-in blocks and exit")
	restoreFile := flag.String("restore", "", "restore this console backup (database and data files) and exit; stop the server first")
	restorePass := flag.String("restore-passphrase-file", "", "file with the passphrase of an encrypted backup (or set WATCHZIT_BACKUP_PASSPHRASE)")
	showVersion := flag.Bool("version", false, "print the version and exit")
	runHelper := flag.Bool("helper", false, "root helper: handle a request of the console (updates, time zone, network) and exit; started by watchzit-helper.service")
	healthcheck := flag.Bool("healthcheck", false, "container image: exit 0 when the console answers (used by HEALTHCHECK)")
	showToken := flag.Bool("setup-token", false, "print the setup token (until the first administrator exists) and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println("watchzit-server", version)
		return nil
	}
	raiseCaps()
	if *healthcheck {
		return checkHealth(*dataDir)
	}
	if *showToken {
		b, err := os.ReadFile(filepath.Join(*dataDir, "setup-token.txt")) // #nosec G304 -- our data directory
		if err != nil {
			return errors.New("no setup token: the first administrator exists already (or the server has not started yet)")
		}
		fmt.Print(string(b))
		return nil
	}
	if *devNo2FA && !*devDB {
		return errors.New("--dev-no-2fa works only together with --dev-embedded-db")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *runHelper {
		// Its own log in a directory only root can write.
		out := io.Writer(os.Stdout)
		if lw, err := logfile.Open("/var/log/watchzit-helper/helper.log", 0o644); err == nil {
			_ = os.Chmod("/var/log/watchzit-helper", 0o755) // #nosec G302 -- the console reads it, only root writes
			defer lw.Close()
			out = io.MultiWriter(os.Stdout, lw)
		}
		hlog := slog.New(slog.NewTextHandler(out, nil))
		h := &helper.Helper{DataDir: *dataDir, CacheDir: "/var/cache/watchzit", EnvFile: "/etc/watchzit/server.env", Binary: "/usr/bin/watchzit-server",
			Run: helper.RunCommand, Log: func(format string, args ...any) { hlog.Info(fmt.Sprintf(format, args...)) }}
		return h.Handle(ctx)
	}

	if err := os.MkdirAll(*dataDir, 0o700); err != nil {
		return err
	}
	var logOut io.Writer = os.Stdout
	if lw, err := logfile.Open(filepath.Join(*dataDir, "logs", "server.log"), 0o600); err == nil {
		defer lw.Close()
		logOut = io.MultiWriter(os.Stdout, lw)
	}
	log := slog.New(slog.NewTextHandler(logOut, nil))

	if *devDB {
		pg, url, err := startEmbeddedDB(*dataDir)
		if err != nil {
			return fmt.Errorf("embedded database: %w", err)
		}
		defer pg.Stop()
		*dbURL = url
		log.Warn("using the embedded development database", "dir", filepath.Join(*dataDir, "pgdata"))
	}
	if *dbURL == "" {
		return errors.New("database URL required (--db or WATCHZIT_DB)")
	}
	if *restoreFile != "" {
		return restoreBackup(ctx, *restoreFile, *restorePass, *dataDir, *dbURL)
	}
	if inContainer() {
		if name, err := backupBeforeMigration(ctx, *dbURL, *dataDir, version); err != nil {
			return err
		} else if name != "" {
			log.Warn("backed up the console before this version changes the database", "file", filepath.Join(*dataDir, "backups", name))
		}
		if err := syncImageDownloads(filepath.Join(*dataDir, "downloads")); err != nil {
			log.Warn("cannot copy the agent installers of the image", "err", err)
		}
	}
	// For the root helper, which waits for this version after an update:
	// changing a large database takes a while (not for the commands that run
	// beside the server).
	started := time.Now().UTC()
	if !*resetACL && *resetPass == "" && *unblock == "" {
		if err := helper.WriteServerInfo(*dataDir, helper.ServerInfo{Version: version, State: helper.StateStarting, Started: started}); err != nil {
			log.Warn("cannot write the helper information", "err", err)
		}
	}
	st, err := store.Open(ctx, *dbURL)
	if err != nil {
		return err
	}
	defer st.Close()
	st.SetLogger(log)
	if inContainer() {
		if err := recordVersion(*dataDir, version); err != nil {
			log.Warn("cannot record the version in the data directory", "err", err)
		}
	}
	key, created, err := store.LoadOrCreateSecretKey(*dataDir)
	if err != nil {
		return fmt.Errorf("secret key: %w", err)
	}
	if err := st.UseSecretKey(key); err != nil {
		return err
	}
	if created {
		log.Warn("created a new secret key; back it up together with the database", "file", filepath.Join(*dataDir, store.SecretKeyFile))
	}

	switch {
	case *resetACL:
		if err := web.ResetMgmtAllowList(ctx, st); err != nil {
			return err
		}
		_ = st.Audit(ctx, "-", "local", "settings.network.reset", "settings", "console allow-list reset to the private networks from the command line")
		fmt.Println("The console allows the private networks again. Restart the service if it is running.")
		return nil
	case *resetPass != "":
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		pw := strings.TrimRight(line, "\r\n")
		us, err := st.Users(ctx)
		if err != nil {
			return err
		}
		for _, u := range us {
			if u.Username != *resetPass {
				continue
			}
			if err := st.SetPassword(ctx, u.ID, pw, false, ""); err != nil {
				return err
			}
			_, _ = st.Unblock(ctx, "all")
			_ = st.Audit(ctx, "-", "local", "user.password", "user:"+u.Username, "password set and sign-in blocks lifted from the command line (setup menu)")
			fmt.Printf("The password of %s was changed and sign-in blocks were lifted.\n", u.Username)
			return nil
		}
		return fmt.Errorf("there is no user %q", *resetPass)
	case *unblock != "":
		n, err := st.Unblock(ctx, *unblock)
		if err != nil {
			return err
		}
		_ = st.Audit(ctx, "-", "local", "login.unblock", "ip:"+*unblock, "sign-in block lifted from the command line")
		fmt.Printf("Lifted %d block(s).\n", n)
		return nil
	}

	db := tsdb.New(st.Pool(), log)
	pl := poller.New(st, db, log)
	alerts := alert.New(st, log)
	pl.OnChange = func(cs []store.StatusChange) {
		for _, c := range cs {
			log.Info("check status changed", "check", c.CheckID, "device", c.DeviceID, "from", c.From, "to", c.To, "result", c.Text)
		}
		alerts.Kick()
	}
	srv, err := web.New(ctx, st, db, pl, log)
	if err != nil {
		return err
	}
	srv.Version = version
	srv.Receivers = web.ReceiverListen{Syslog: *syslogListen, Trap: *trapListen, NetFlow: *netflowListen, SFlow: *sflowListen}
	if err := srv.Receivers.Validate(); err != nil {
		return err
	}
	srv.Container = inContainer()
	srv.Alerts = alerts
	alerts.Notify = srv.Notify
	alerts.History = srv.MetricHistory
	alerts.HourlyHistory = srv.MetricHourly
	// syslog messages and SNMP traps from devices
	logs := logrecv.New(st, log)
	srv.Logs = logs
	if lc := srv.LogConfig(ctx); lc.Syslog || lc.Traps {
		if err := logs.Apply(lc); err != nil {
			log.Error("syslog and traps", "err", err)
		}
	}
	// traffic flows (NetFlow, IPFIX, sFlow)
	flows := flow.New(st, log)
	srv.Flows = flows
	if fc := srv.FlowConfig(ctx); fc.Enabled {
		if err := flows.Apply(fc); err != nil {
			log.Error("traffic flows", "err", err)
		}
	}
	srv.DownloadsDir = filepath.Join(*dataDir, "downloads")
	srv.DataDir = *dataDir
	if srv.LauncherKey, err = launch.LoadOrCreateKey(filepath.Join(*dataDir, launch.KeyFile)); err != nil {
		return fmt.Errorf("launcher key: %w", err)
	}
	if *devNo2FA {
		srv.DevNo2FA = true
		log.Warn("TEST MODE: two-factor sign-in is switched off (--dev-no-2fa); never use this on a production server")
		_ = st.Audit(ctx, "-", "local", "settings.2fa.off", "server", "server started with --dev-no-2fa: sign-in with the password only")
	}
	// network actions a stopped server left behind
	if err := srv.RecoverOps(ctx); err != nil {
		return err
	}
	net0, err := srv.Network(ctx)
	if err != nil {
		return err
	}
	if *mgmtListen != "" {
		net0.MgmtListen = *mgmtListen
	}
	if *agentListen != "" {
		net0.AgentListen = *agentListen
	}
	if err := net0.Validate(); err != nil {
		return err
	}
	srv.RunningMgmt, srv.RunningAgent = net0.MgmtListen, net0.AgentListen
	srv.ListenOverride = *mgmtListen != "" || *agentListen != ""

	consoleCert, err := tlsutil.LoadOrCreate(filepath.Join(*dataDir, "tls"), "console", "WatchZit console", 5)
	if err != nil {
		return fmt.Errorf("console certificate: %w", err)
	}
	// agents pin this certificate at enrollment: it lives long and stays
	agentCert, err := tlsutil.LoadOrCreate(filepath.Join(*dataDir, "tls"), "agent", "WatchZit agent endpoint", 20)
	if err != nil {
		return fmt.Errorf("agent certificate: %w", err)
	}
	srv.AgentFingerprint = tlsutil.Fingerprint(agentCert)

	if n, err := st.UserCount(ctx); err != nil {
		return err
	} else if n == 0 {
		tok := auth.RandomToken(18)
		p := filepath.Join(*dataDir, "setup-token.txt")
		if err := os.WriteFile(p, []byte(tok+"\n"), 0o600); err != nil {
			return err
		}
		srv.SetSetupToken(tok)
		srv.SetupTokenFile = p
		log.Warn("no users yet: open the console and finish the setup; the setup token is in the file", "file", p)
	}

	errc := make(chan error, 3)
	var servers []*http.Server
	raw, err := net.Listen("tcp", net0.MgmtListen)
	if err != nil {
		return fmt.Errorf("console listener %s: %w", net0.MgmtListen, err)
	}
	cfg := srv.StartConsoleTLS(ctx, *dataDir, consoleCert, net0.MgmtListen)
	l := tls.NewListener(&netacl.Listener{Listener: raw, List: srv.MgmtACL, OnRefuse: func(remote string) {
		log.Debug("connection refused by allow-list", "remote", remote)
	}}, cfg)
	hs := &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 60 * time.Second, WriteTimeout: 120 * time.Second,
		IdleTimeout: 120 * time.Second, MaxHeaderBytes: 64 << 10, ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelDebug)}
	servers = append(servers, hs)
	go func() { errc <- hs.Serve(l) }()
	log.Info("listening", "listener", "console", "addr", raw.Addr().String())
	raw2, err := net.Listen("tcp", net0.AgentListen)
	if err != nil {
		return fmt.Errorf("agent listener %s: %w", net0.AgentListen, err)
	}
	al := tls.NewListener(&netacl.Listener{Listener: raw2, List: srv.AgentACL, OnRefuse: func(remote string) {
		log.Debug("agent connection refused by allow-list", "remote", remote)
	}}, tlsutil.AgentServerConfig(agentCert))
	as := &http.Server{Handler: srv.AgentHandler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 16 << 10,
		ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelDebug)}
	servers = append(servers, as)
	go func() { errc <- as.Serve(al) }()
	log.Info("listening", "listener", "agent", "addr", raw2.Addr().String(), "fingerprint", srv.AgentFingerprint)
	if *devHTTP != "" {
		a, ok := netacl.AddrOf(*devHTTP)
		if !ok || !a.IsLoopback() {
			return errors.New("--dev-http must be a loopback address such as 127.0.0.1:8080")
		}
		dh := &http.Server{Addr: *devHTTP, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}
		servers = append(servers, dh)
		go func() { errc <- dh.ListenAndServe() }()
		log.Warn("development HTTP console (no TLS)", "addr", *devHTTP)
	}
	log.Info("WatchZit server started", "version", version)

	done := make(chan struct{}, 5)
	go func() { db.Run(ctx); done <- struct{}{} }()
	go func() { pl.Run(ctx); done <- struct{}{} }()
	// a panic in one of these is logged and the job starts again; db and pl
	// keep the state of what is being written, there the whole server does
	job := func(what string, run func(context.Context)) { go safe.Loop(ctx, log, what, run) }
	go func() { safe.Loop(ctx, log, "alerts", alerts.Run); done <- struct{}{} }()
	job("escalation", srv.RunEscalation)
	job("report email", srv.RunReportMail)
	// both store what they still hold at the end
	go func() { safe.Loop(ctx, log, "syslog and traps", logs.Run); done <- struct{}{} }()
	go func() { safe.Loop(ctx, log, "flows", flows.Run); done <- struct{}{} }()
	job("discovery", srv.RunDiscovery)
	job("collector sweep", srv.RunCollectorSweep)
	job("agent sweep", srv.RunAgentSweep)
	job("configuration backups", srv.RunConfigBackups)
	job("automatic maps", srv.RunAutoMaps)
	job("console backups", func(ctx context.Context) {
		t := time.NewTicker(5 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				srv.RunConsoleBackups(ctx)
			}
		}
	})
	job("updates", srv.RunUpdates)
	job("firmware check", srv.RunFirmwareCheck)
	// For the root helper: which version runs and where (it checks this after an update).
	if err := helper.WriteServerInfo(*dataDir, helper.ServerInfo{Version: version, MgmtListen: net0.MgmtListen, Started: started}); err != nil {
		log.Warn("cannot write the helper information", "err", err)
	}
	go func() {
		t := time.NewTicker(time.Hour)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				_ = st.PurgeSessions(ctx)
				_ = st.PurgeIdempotency(ctx)
				_ = st.PurgeNetOps(ctx)
			}
		}
	}()

	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}
	stop()
	shut, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, h := range servers {
		_ = h.Shutdown(shut)
	}
	for range cap(done) {
		<-done
	}
	srv.WaitNotifications()
	// samples that came while the others stopped (agents, the last checks)
	last, done2 := context.WithTimeout(context.Background(), 10*time.Second)
	defer done2()
	if err := db.Flush(last); err != nil {
		log.Error("the last samples were not stored", "err", err)
	}
	log.Info("stopped")
	return nil
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// startEmbeddedDB runs PostgreSQL from the data directory on a fixed
// loopback port (development only).
func startEmbeddedDB(dir string) (*embeddedpostgres.EmbeddedPostgres, string, error) {
	const port = 54339
	pg := embeddedpostgres.NewDatabase(embeddedpostgres.DefaultConfig().Port(port).
		DataPath(filepath.Join(dir, "pgdata")).RuntimePath(filepath.Join(dir, "pgrt")).
		BinariesPath(filepath.Join(dir, "pgbin")).Database("watchzit").Logger(io.Discard))
	// A server that was killed (not stopped) leaves its PostgreSQL running;
	// stop that one first so a restart works.
	if _, err := os.Stat(filepath.Join(dir, "pgdata", "postmaster.pid")); err == nil {
		ctl := filepath.Join(dir, "pgbin", "bin", "pg_ctl")
		if runtime.GOOS == "windows" {
			ctl += ".exe"
		}
		_ = exec.Command(ctl, "stop", "-D", filepath.Join(dir, "pgdata"), "-m", "fast").Run() // #nosec G204 -- our own binary in the data directory
	}
	if err := pg.Start(); err != nil {
		return nil, "", err
	}
	return pg, fmt.Sprintf("postgres://postgres:postgres@127.0.0.1:%d/watchzit?sslmode=disable", port), nil
}

// restoreBackup puts a console backup back (server stopped): the whole file
// is checked and its files staged first, then the database is restored in
// one transaction and the files are moved into place (see backup.Restore).
// The server migrates to its own version when it starts.
func restoreBackup(ctx context.Context, file, passFile, dataDir, dbURL string) error {
	pass := os.Getenv("WATCHZIT_BACKUP_PASSPHRASE")
	if passFile != "" {
		b, err := os.ReadFile(passFile) // #nosec G304 -- the administrator names the file
		if err != nil {
			return err
		}
		pass = strings.TrimRight(string(b), "\r\n")
	}
	f, err := os.Open(file) // #nosec G304 -- the administrator names the file
	if err != nil {
		return err
	}
	defer f.Close()
	m, err := backup.Restore(ctx, f, pass, dataDir, func(ctx context.Context, r io.Reader) error {
		return store.RestoreDump(ctx, dbURL, r)
	})
	if err != nil {
		return fmt.Errorf("restore: %w", err)
	}
	fmt.Printf("Restored the backup of %s (WatchZit %s, %d files). Start the server now.\n",
		m.Created.Local().Format("2006-01-02 15:04"), m.ServerVersion, len(m.Files))
	return nil
}
