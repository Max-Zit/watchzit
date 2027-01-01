package web_test

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/cfgbackup"
	"github.com/max-zit/watchzit/internal/store"
	"github.com/max-zit/watchzit/internal/web"
)

// TestConfigBackup: a device's configuration is read, kept as a version
// only when it changed, compared with the one before, and the change goes
// to the device's log; the password is sealed and viewers see nothing.
func TestConfigBackup(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c, _ := e.setupAdmin("192.168.1.10")
	c.post("/devices/new", "name", "core", "address", "10.0.0.1", "ping", "1")
	conf := "/system identity set name=core\n/ip address add address=10.0.0.1/24 interface=ether1\n"
	var got cfgbackup.Target
	old := web.FetchConfig
	web.FetchConfig = func(_ context.Context, t cfgbackup.Target) (*cfgbackup.Result, error) {
		got = t
		return &cfgbackup.Result{Text: conf, HostKey: "ssh-ed25519 AAAAlab"}, nil
	}
	defer func() { web.FetchConfig = old }()

	if r := c.post("/devices/1/backup", "method", "mikrotik", "user", "backup", "port", "22", "enabled", "1"); !strings.Contains(c.get(r.loc).body, "password or a private key") {
		t.Fatal("a backup without a password was accepted")
	}
	if r := c.post("/devices/1/backup", "method", "mikrotik", "user", "backup", "port", "22", "secret", "s3cret!", "enabled", "1"); r.code != 303 {
		t.Fatalf("settings: %d", r.code)
	}
	var sealed string
	_ = e.st.Pool().QueryRow(ctx, `SELECT secret FROM device_backup WHERE device_id=1`).Scan(&sealed)
	if !strings.HasPrefix(sealed, "v1:") {
		t.Fatal("the password is not sealed")
	}
	c.post("/devices/1/backup/run")
	if got.Password != "s3cret!" || got.Method != "mikrotik" || got.Address != "10.0.0.1" {
		t.Fatalf("target: %+v", got)
	}
	c.post("/devices/1/backup/run") // unchanged: no new version
	conf = strings.Replace(conf, "name=core", "name=core-1", 1)
	c.post("/devices/1/backup/run")
	vs, _ := e.st.ConfigVersions(ctx, 1)
	if len(vs) != 2 || vs[0].Added != 1 || vs[0].Removed != 1 {
		t.Fatalf("versions: %+v", vs)
	}
	b, _ := e.st.DeviceBackupOf(ctx, 1)
	if b.HostKey != "ssh-ed25519 AAAAlab" || b.LastError != "" {
		t.Fatalf("backup state: %+v", b)
	}
	r := c.get("/devices/1/configs/" + strconv.FormatInt(vs[0].ID, 10))
	if !strings.Contains(r.body, "+ /system identity set name=core-1") || !strings.Contains(r.body, "- /system identity set name=core") {
		t.Fatalf("diff page")
	}
	if r := c.get("/devices/1/configs/" + strconv.FormatInt(vs[0].ID, 10) + "?download=1"); r.body != conf || !strings.Contains(r.hdr.Get("Content-Disposition"), "core-") {
		t.Fatalf("download: %q", r.body)
	}
	if r := c.get("/devices/1"); !strings.Contains(r.body, "Configuration backups") || !strings.Contains(r.body, "+1") {
		t.Fatal("device page lacks the backups")
	}
	if ls, _ := e.st.Logs(ctx, store.LogFilter{DeviceID: 1, MaxLevel: 7}); len(ls) != 1 || !strings.Contains(ls[0].Message, "configuration changed: +1") {
		t.Fatalf("log: %+v", ls)
	}
	// a failure is recorded and logged
	web.FetchConfig = func(context.Context, cfgbackup.Target) (*cfgbackup.Result, error) { return nil, cfgbackup.ErrHostKey }
	if r := c.post("/devices/1/backup/run"); !strings.Contains(c.get(r.loc).body, "host key of the device changed") {
		t.Fatal("no message for a changed host key")
	}
	if b, _ := e.st.DeviceBackupOf(ctx, 1); b.LastError == "" {
		t.Fatal("the failure was not recorded")
	}

	// viewers neither see configurations nor the backup settings
	c.post("/users", "username", "watcher", "password", "watcher password 1", "role", "viewer")
	v := e.client("192.168.1.30")
	v.post("/login", "username", "watcher", "password", "watcher password 1")
	e.enroll(v)
	v.post("/account/password", "current", "watcher password 1", "password", "new watcher pass 1", "password2", "new watcher pass 1")
	if r := v.get("/devices/1/configs/" + strconv.FormatInt(vs[0].ID, 10)); r.code != 403 {
		t.Fatalf("viewer read a configuration: %d", r.code)
	}
	if r := v.get("/devices/1"); strings.Contains(r.body, "Configuration backups") {
		t.Fatal("viewer sees the backups")
	}
}

// TestConfigBackupIncomplete: a configuration the device did not send to
// its end is kept apart: marked, reported, never in the place of a whole
// one; a device whose end cannot be recognised is not blamed.
func TestConfigBackupIncomplete(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c, _ := e.setupAdmin("192.168.1.10")
	for i, m := range []string{"mikrotik", "cisco", "cisco", "fortigate"} {
		id := strconv.Itoa(i + 1)
		c.post("/devices/new", "name", "d"+id, "address", "10.0.0."+id, "ping", "1")
		c.post("/devices/"+id+"/backup", "method", m, "user", "backup", "port", "22", "secret", "s3cret!", "enabled", "1")
	}
	if err := e.st.SetSetting(ctx, "config_backup", map[string]any{"hour": 2, "keep": 4}); err != nil {
		t.Fatal(err)
	}
	var res cfgbackup.Result
	old := web.FetchConfig
	web.FetchConfig = func(context.Context, cfgbackup.Target) (*cfgbackup.Result, error) { r := res; return &r, nil }
	defer func() { web.FetchConfig = old }()
	run := func(dev int, text string, incomplete bool) string {
		t.Helper()
		e.now = e.now.Add(time.Minute)
		res = cfgbackup.Result{Text: text, HostKey: "k", Incomplete: incomplete}
		r := c.post("/devices/" + strconv.Itoa(dev) + "/backup/run")
		return c.get(strings.TrimSuffix(r.loc, "#backup")).body
	}
	state := func(dev int64) (whole, cut int, lastErr string) {
		t.Helper()
		vs, err := e.st.ConfigVersions(ctx, dev)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range vs {
			if v.Incomplete {
				cut++
			} else {
				whole++
			}
		}
		b, _ := e.st.DeviceBackupOf(ctx, dev)
		return whole, cut, b.LastError
	}
	ros := func(n int) string {
		return "/system identity set name=core" + strconv.Itoa(n) + "\n/ip address add address=10.0.0.1/24\n"
	}
	for i := range 6 {
		run(1, ros(i), false)
	}
	for i := range 6 {
		if b := run(1, ros(i)[:35], true); !strings.Contains(b, "did not send its whole configuration") || !strings.Contains(b, ">incomplete<") {
			t.Fatalf("the page does not say that it is incomplete: message %v, badge %v", strings.Contains(b, "did not send its whole configuration"), strings.Contains(b, ">incomplete<"))
		}
	}
	run(1, ros(5)[:35], true) // the same again
	if w, n, msg := state(1); w != 4 || n != 3 || msg == "" {
		t.Fatalf("%d whole and %d incomplete versions, error %q, want 4 and 3", w, n, msg)
	}
	if v, _ := e.st.LatestConfig(ctx, 1); v == nil || v.Content != ros(5) {
		t.Fatalf("last whole one: %+v", v)
	}
	if ls, _ := e.st.Logs(ctx, store.LogFilter{DeviceID: 1, MaxLevel: 4}); len(ls) != 7 || !strings.Contains(ls[0].Message, "incomplete") {
		t.Fatalf("log: %d", len(ls))
	}
	run(1, ros(5), false) // whole again, and not changed
	if w, _, msg := state(1); w != 4 || msg != "" {
		t.Fatalf("%d whole versions, error %q", w, msg)
	}

	ios := "version 15.2\nhostname sw\ninterface Gi1/0/1\n switchport mode access\nend\n"
	run(2, ios, false)
	run(2, ios[:50], false)
	if w, n, msg := state(2); w != 1 || n != 1 || msg == "" {
		t.Fatalf("IOS: %d whole, %d incomplete, %q", w, n, msg)
	}
	run(3, "hostname other\ninterface 1\nexit\n", false) // read like Cisco, another end
	run(3, "hostname other\ninterface 2\nexit\n", false)
	run(4, "config system global\nend\n", true)
	res.Cut = true
	e.now = e.now.Add(time.Minute)
	res.Text = "config system global\nset x"
	c.post("/devices/4/backup/run")
	if w, n, msg := state(4); w != 1 || n != 1 || msg == "" {
		t.Fatalf("cut off: %d whole, %d incomplete, %q", w, n, msg)
	}
	res.Cut = false
	run(4, "config system global\nend\n", true)
	for d, want := range map[int64]int{3: 2} {
		if w, n, msg := state(d); w != want || n != 0 || msg != "" {
			t.Fatalf("device %d: %d whole, %d incomplete, %q", d, w, n, msg)
		}
	}
	vs, _ := e.st.ConfigVersions(ctx, 1)
	c.get("/devices/1/configs/" + strconv.FormatInt(vs[0].ID, 10) + "?download=1")
	if au, _ := e.st.AuditEntries(ctx, store.AuditFilter{Query: "backup.view"}); len(au) != 1 || !strings.Contains(au[0].Detail, "downloaded") {
		t.Fatalf("audit of a download: %+v", au)
	}
}

// TestNightlyBackupsResume: a night that a restart cut off goes on with the
// devices that are left, and the settings a person made stay.
func TestNightlyBackupsResume(t *testing.T) {
	e := newEnv(t)
	c, _ := e.setupAdmin("192.168.1.10")
	for _, id := range []string{"1", "2", "3"} {
		c.post("/devices/new", "name", "d"+id, "address", "10.0.0."+id, "ping", "1")
		c.post("/devices/"+id+"/backup", "method", "mikrotik", "user", "backup", "port", "22", "secret", "s3cret!", "enabled", "1")
	}
	life, stop := context.WithCancel(context.Background())
	var ran []string
	old := web.FetchConfig
	web.FetchConfig = func(ctx context.Context, t cfgbackup.Target) (*cfgbackup.Result, error) {
		if t.Address == "10.0.0.2" && ctx == life { // the server stops during the second
			if err := e.st.SetSetting(context.Background(), "config_backup", map[string]any{"hour": 1, "keep": 500}); err != nil {
				return nil, err
			}
			stop()
			return nil, ctx.Err()
		}
		ran = append(ran, t.Address)
		return &cfgbackup.Result{Text: "/system identity set name=x\n", HostKey: "k"}, nil
	}
	defer func() { web.FetchConfig = old }()
	e.srv.NightlyBackups(life)
	if len(ran) != 1 {
		t.Fatalf("ran %v", ran)
	}
	for range 2 {
		e.srv.NightlyBackups(context.Background())
	}
	if strings.Join(ran, " ") != "10.0.0.1 10.0.0.2 10.0.0.3" {
		t.Fatalf("ran %v, want each once", ran)
	}
	var s web.ConfigBackupSettings
	if err := e.st.GetSetting(context.Background(), "config_backup", &s); err != nil || s.Hour != 1 || s.Keep != 500 || s.Last == "" {
		t.Fatalf("settings %+v %v", s, err)
	}
	e.now = e.now.AddDate(0, 0, 1)
	e.srv.NightlyBackups(context.Background())
	if len(ran) != 6 {
		t.Fatalf("the next night: %v", ran)
	}

	// a device that brings the server down is not read again that night
	e.now = e.now.AddDate(0, 0, 1)
	day := e.now.Local().Format("2006-01-02")
	web.FetchConfig = func(ctx context.Context, t cfgbackup.Target) (*cfgbackup.Result, error) {
		if t.Address == "10.0.0.1" {
			panic("down")
		}
		ran = append(ran, t.Address)
		return &cfgbackup.Result{Text: "/system identity set name=x\n", HostKey: "k"}, nil
	}
	func() {
		defer func() { _ = recover() }()
		e.srv.NightlyBackups(context.Background())
	}()
	if b, err := e.st.DeviceBackupOf(context.Background(), 1); err != nil || b.LastNight != day {
		t.Fatalf("not noted before the read: %+v %v", b, err)
	}
	e.srv.NightlyBackups(context.Background())
	if len(ran) != 8 {
		t.Fatalf("after the restart: %v", ran[6:])
	}
}
