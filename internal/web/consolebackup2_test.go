package web_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/backup"
)

// TestConsoleBackupSFTPNeedsPassphrase: the SFTP copy carries the stored
// passwords of the devices off the server, so turning it on needs a backup
// passphrase; a set-up from before without one keeps working but the page
// warns, and its passphrase cannot be removed while the copy is on.
func TestConsoleBackupSFTPNeedsPassphrase(t *testing.T) {
	e := newEnv(t)
	e.srv.DataDir = t.TempDir()
	admin, _ := e.setupAdmin("192.168.1.10")
	ctx := t.Context()
	sftp := []string{"enabled", "1", "hour", "2", "keep", "7", "sftp_enabled", "1", "sftp_host", "nas.example.com", "sftp_user", "wz", "sftp_password", "nas password"}
	copying := func() bool { return e.srv.ConsoleBackupSettingsForTest(ctx).SFTP.Enabled }

	r := admin.post("/settings/console-backup", sftp...)
	if copying() || !strings.Contains(admin.get(r.loc).body, "The SFTP copy needs a backup passphrase") {
		t.Fatal("SFTP copy turned on without a passphrase")
	}
	const pass = "a long backup passphrase"
	admin.post("/settings/console-backup", append(sftp, "passphrase", pass, "passphrase2", pass)...)
	if !copying() {
		t.Fatal("SFTP copy with a passphrase refused")
	}
	// removing the passphrase while copying is refused
	admin.post("/settings/console-backup", append(sftp, "passphrase_clear", "1")...)
	if b := e.srv.ConsoleBackupSettingsForTest(ctx); b.Passphrase == "" {
		t.Fatal("passphrase removed while copying")
	}

	// a set-up from before the rule: keeps working, with a warning
	old := e.srv.ConsoleBackupSettingsForTest(ctx)
	old.Passphrase = ""
	if err := e.st.SetSetting(ctx, "console_backup", old); err != nil {
		t.Fatal(err)
	}
	if b := admin.get("/settings/console-backup").body; !strings.Contains(b, "The copies on the SFTP server are not encrypted") {
		t.Fatal("no warning for an unencrypted SFTP copy")
	}
	at3 := append([]string{}, sftp...)
	at3[3] = "3"
	admin.post("/settings/console-backup", at3...)
	if b := e.srv.ConsoleBackupSettingsForTest(ctx); !b.SFTP.Enabled || b.Hour != 3 {
		t.Fatalf("existing set-up could not be saved: %+v", b)
	}
}

// TestConsoleBackupListAndDownload: encrypted backups are marked as such in
// the list, and a large download is not cut by the server's usual write
// timeout.
func TestConsoleBackupListAndDownload(t *testing.T) {
	e := newEnv(t)
	dir := t.TempDir()
	e.srv.DataDir = dir
	admin, _ := e.setupAdmin("127.0.0.1")
	bdir := filepath.Join(dir, "backups")
	_ = os.MkdirAll(bdir, 0o700)
	enc := "watchzit-backup-20261027-090000" + backup.Ext
	if err := os.WriteFile(filepath.Join(bdir, enc), []byte(backup.EncMagic+"sealed data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b := admin.get("/settings/console-backup").body; !strings.Contains(b, `title="encrypted"`) {
		t.Fatal("encrypted backup not marked")
	}

	big := "watchzit-backup-20261027-100000" + backup.Ext
	const size = 24 << 20
	if err := os.WriteFile(filepath.Join(bdir, big), make([]byte, size), 0o600); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(e.h)
	ts.Config.WriteTimeout = 300 * time.Millisecond // as the console's 120 s on a slow line
	ts.Start()
	defer ts.Close()
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/settings/console-backup/file/"+big, nil)
	for k, v := range admin.cookies {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	res, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("download: %d", res.StatusCode)
	}
	var got int64
	buf := make([]byte, 256<<10)
	for {
		n, err := res.Body.Read(buf)
		got += int64(n)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("download cut after %d bytes: %v", got, err)
		}
		time.Sleep(15 * time.Millisecond) // a slow line
	}
	if got != size {
		t.Fatalf("downloaded %d of %d bytes", got, size)
	}
}

// TestConsoleBackupLegacySFTPTarget: an SFTP copy from before the passphrase
// rule keeps running as it is, but pointing it at another host, user, port
// or folder needs a passphrase.
func TestConsoleBackupLegacySFTPTarget(t *testing.T) {
	e := newEnv(t)
	e.srv.DataDir = t.TempDir()
	admin, _ := e.setupAdmin("192.168.1.10")
	ctx := t.Context()
	base := map[string]string{"enabled": "1", "hour": "2", "keep": "7", "sftp_enabled": "1", "sftp_host": "nas.example.com", "sftp_port": "22", "sftp_user": "wz", "sftp_dir": "backups"}
	form := func(k, v string) []string {
		var kv []string
		for key, val := range base {
			if key == k {
				val = v
			}
			kv = append(kv, key, val)
		}
		return kv
	}
	const pass = "a long backup passphrase"
	admin.post("/settings/console-backup", append(form("", ""), "sftp_password", "nas password", "passphrase", pass, "passphrase2", pass)...)
	old := e.srv.ConsoleBackupSettingsForTest(ctx)
	if !old.SFTP.Enabled {
		t.Fatal("set-up refused")
	}
	// as from before the rule: no passphrase
	old.Passphrase = ""
	reset := func() {
		if err := e.st.SetSetting(ctx, "console_backup", old); err != nil {
			t.Fatal(err)
		}
	}
	for _, change := range [][2]string{{"sftp_host", "evil.example.com"}, {"sftp_user", "other"}, {"sftp_port", "2222"}, {"sftp_dir", "elsewhere"}} {
		reset()
		r := admin.post("/settings/console-backup", form(change[0], change[1])...)
		b := e.srv.ConsoleBackupSettingsForTest(ctx)
		if b.SFTP.Host != "nas.example.com" || b.SFTP.User != "wz" || b.SFTP.Port != 22 || b.SFTP.Dir != "backups" {
			t.Fatalf("%s changed without a passphrase: %+v", change[0], b.SFTP)
		}
		if !strings.Contains(admin.get(r.loc).body, "The SFTP copy needs a backup passphrase") {
			t.Fatalf("%s: no message", change[0])
		}
	}
	// unchanged target: still saves (another hour)
	reset()
	admin.post("/settings/console-backup", form("hour", "4")...)
	if b := e.srv.ConsoleBackupSettingsForTest(ctx); !b.SFTP.Enabled || b.Hour != 4 {
		t.Fatalf("unchanged set-up could not be saved: %+v", b)
	}
	// with a passphrase the target may change
	admin.post("/settings/console-backup", append(form("sftp_host", "nas2.example.com"), "passphrase", pass, "passphrase2", pass)...)
	if b := e.srv.ConsoleBackupSettingsForTest(ctx); b.SFTP.Host != "nas2.example.com" || b.Passphrase == "" {
		t.Fatalf("change with a passphrase refused: %+v", b.SFTP)
	}
}
