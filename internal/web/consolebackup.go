package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/max-zit/watchzit/internal/backup"
	"github.com/max-zit/watchzit/internal/safe"
	"github.com/max-zit/watchzit/internal/store"
)

// Backups of the console itself: the database (with the metric history) and
// the secret key, the launcher key and the certificates, written to
// data-dir/backups on a schedule (and on request), optionally encrypted and
// copied to an SFTP folder. A restore runs with the server stopped
// (watchzit-server --restore, or the appliance's setup menu).

const (
	settingConsoleBackup = "console_backup"
	backupPrefix         = "watchzit-backup-"
	sealBackupKey        = "settings.backup.passphrase"
	sealSFTPPass         = "settings.backup.sftp.password"
	sealSFTPKey          = "settings.backup.sftp.key"
)

// ConsoleBackupSettings control the console backups. The passphrase and the SFTP
// password and key are sealed with the server's secret key.
type ConsoleBackupSettings struct {
	Enabled    bool   `json:"enabled"`
	Hour       int    `json:"hour"`
	Keep       int    `json:"keep"`
	Passphrase string `json:"passphrase,omitempty"`
	MailTo     string `json:"mail_to,omitempty"` // who hears of a failed backup
	SFTP       struct {
		Enabled  bool   `json:"enabled"`
		Host     string `json:"host"`
		Port     int    `json:"port"`
		User     string `json:"user"`
		Password string `json:"password,omitempty"`
		Key      string `json:"key,omitempty"`
		Dir      string `json:"dir"`
		HostKey  string `json:"host_key"`
	} `json:"sftp"`
	// SetAt is when the daily backup was switched on or its hour changed.
	SetAt     time.Time `json:"set_at,omitzero"`
	LastRun   time.Time `json:"last_run"`
	LastOK    bool      `json:"last_ok"`
	LastError string    `json:"last_error,omitempty"`
	LastFile  string    `json:"last_file,omitempty"`
	LastSize  int64     `json:"last_size,omitempty"`
	LastCopy  string    `json:"last_copy,omitempty"` // SFTP result of the last backup
}

func defaultConsoleBackup() ConsoleBackupSettings { return ConsoleBackupSettings{Hour: 2, Keep: 7} }

// consoleBackupSettings reads the settings. An error is never "defaults": a
// backup written with them would be unencrypted and not copied.
func (s *Server) consoleBackupSettings(ctx context.Context) (ConsoleBackupSettings, error) {
	b := defaultConsoleBackup()
	if err := s.store.GetSetting(ctx, settingConsoleBackup, &b); err != nil {
		return b, fmt.Errorf("the backup settings cannot be read: %w", err)
	}
	if b.Keep < 1 {
		b.Keep = 7
	}
	return b, nil
}

// consoleBackupRunner allows one backup at a time.
type consoleBackupRunner struct {
	mu      sync.Mutex
	running bool
}

func (s *Server) backupDir() string { return filepath.Join(s.DataDir, "backups") }

// RunConsoleBackups starts the scheduled backup once a day at the set hour.
func (s *Server) RunConsoleBackups(ctx context.Context) {
	if s.DataDir == "" {
		return
	}
	b, err := s.consoleBackupSettings(ctx)
	if err != nil {
		s.log.Error("console backup", "err", err) // tried again in a minute
		return
	}
	now := s.now().Local()
	// at the set hour, or later the same day when the server was off then (or
	// the clock change skipped it); not at once when it was just set up
	due := time.Date(now.Year(), now.Month(), now.Day(), b.Hour, 0, 0, 0, now.Location())
	if !b.Enabled || now.Before(due) || b.SetAt.After(due.Add(time.Hour)) {
		return
	}
	if last := b.LastRun.Local(); last.Year() == now.Year() && last.YearDay() == now.YearDay() {
		return
	}
	s.startBackup("system")
}

// startBackup runs a backup in the background; false when one runs.
func (s *Server) startBackup(by string) bool {
	s.consoleBackups.mu.Lock()
	if s.consoleBackups.running {
		s.consoleBackups.mu.Unlock()
		return false
	}
	s.consoleBackups.running = true
	s.consoleBackups.mu.Unlock()
	go func() { // #nosec G118 -- a backup outlives the request or tick that started it
		defer func() {
			s.consoleBackups.mu.Lock()
			s.consoleBackups.running = false
			s.consoleBackups.mu.Unlock()
		}()
		defer safe.Recover(s.log, "console backup")
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Hour)
		defer cancel()
		s.runBackup(ctx, by)
	}()
	return true
}

func (s *Server) backupRunning() bool {
	s.consoleBackups.mu.Lock()
	defer s.consoleBackups.mu.Unlock()
	return s.consoleBackups.running
}

// runBackup writes one backup, prunes the old ones, copies it to SFTP and
// records the outcome (audit log; an alert email when it fails).
func (s *Server) runBackup(ctx context.Context, by string) {
	start := s.now()
	name, size := "", int64(0)
	b, err := s.consoleBackupSettings(ctx)
	if err == nil {
		name, size, err = s.writeBackup(ctx, b, start)
	}
	b.LastRun, b.LastOK, b.LastError, b.LastCopy = start, err == nil, "", ""
	if err != nil {
		b.LastError = clipText(err.Error(), 500)
	} else {
		b.LastFile, b.LastSize = name, size
		pruned := s.pruneBackups(b.Keep)
		if b.SFTP.Enabled {
			if cerr := s.copyBackup(ctx, b, name, pruned); cerr != nil {
				b.LastOK, b.LastCopy = false, clipText("SFTP: "+cerr.Error(), 500)
			} else {
				b.LastCopy = "ok"
			}
		}
	}
	// a backup that ran into its time limit must still be told
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Minute)
	defer cancel()
	fresh := defaultConsoleBackup() // keep settings saved meanwhile
	serr := s.store.UpdateSetting(ctx, settingConsoleBackup, &fresh, func() error {
		fresh.LastRun, fresh.LastOK, fresh.LastError, fresh.LastCopy = b.LastRun, b.LastOK, b.LastError, b.LastCopy
		if name != "" {
			fresh.LastFile, fresh.LastSize = b.LastFile, b.LastSize
		}
		return nil
	})
	if serr != nil {
		s.log.Error("cannot save the result of the console backup", "err", serr)
	}
	switch {
	case err != nil:
		s.log.Error("console backup failed", "err", err)
		_ = s.store.Audit(ctx, by, "", "backup.failed", "settings", "console backup failed: "+b.LastError)
		s.mailAdmins(ctx, "WatchZit: the console backup failed", "The backup of "+start.Local().Format("2006-01-02 15:04")+" failed:\n\n"+b.LastError+"\n\nSettings → Console backup shows the details.\n")
	case b.LastCopy != "" && b.LastCopy != "ok":
		_ = s.store.Audit(ctx, by, "", "backup.create", "settings", "console backup "+name+" ("+bytesText(uint64(size))+"); copy failed: "+b.LastCopy) // #nosec G115 -- a file size
		s.mailAdmins(ctx, "WatchZit: the backup copy failed", "The backup "+name+" was written on the server, but the copy to the SFTP folder failed:\n\n"+b.LastCopy+"\n")
	default:
		_ = s.store.Audit(ctx, by, "", "backup.create", "settings", "console backup "+name+" ("+bytesText(uint64(size))+")") // #nosec G115 -- a file size
	}
}

// mailAdmins sends a notice to the addresses of the backup settings, when
// an SMTP server is set up.
func (s *Server) mailAdmins(ctx context.Context, subject, body string) {
	n := s.notifySettings(ctx)
	b, err := s.consoleBackupSettings(ctx)
	if err != nil {
		s.log.Warn("notice email failed", "err", err)
		return
	}
	to, err := parseRecipients(b.MailTo)
	if err != nil || len(to) == 0 || !n.Email.Configured() {
		return
	}
	mctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	if err := sendMail(mctx, n.Email, to, subject, body); err != nil {
		s.log.Warn("notice email failed", "err", err)
	}
}

// writeBackup writes the backup file through a temporary name.
func (s *Server) writeBackup(ctx context.Context, b ConsoleBackupSettings, at time.Time) (string, int64, error) {
	dir := s.backupDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", 0, err
	}
	pass := ""
	if b.Passphrase != "" {
		p, err := s.store.OpenSecret(sealBackupKey, b.Passphrase)
		if err != nil {
			return "", 0, errors.New("the backup passphrase cannot be read; set it again")
		}
		pass = p
	}
	name := backupPrefix + at.Local().Format("20060102-150405") + backup.Ext
	tmp := filepath.Join(dir, name+".part")
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) // #nosec G304 -- our own folder and name
	if err != nil {
		return "", 0, err
	}
	_, err = backup.Create(ctx, s.store, s.DataDir, dir, s.Version, pass, f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(tmp)
		return "", 0, err
	}
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		return "", 0, err
	}
	st, err := os.Stat(filepath.Join(dir, name))
	if err != nil {
		return "", 0, err
	}
	return name, st.Size(), nil
}

// consoleBackupFile is a backup in the local folder.
type consoleBackupFile struct {
	Name      string
	Size      uint64
	At        time.Time
	Encrypted bool
}

// localBackups lists the backups, newest first.
func (s *Server) localBackups() []consoleBackupFile {
	ents, err := os.ReadDir(s.backupDir())
	if err != nil {
		return nil
	}
	var out []consoleBackupFile
	for _, e := range ents {
		n := e.Name()
		if !e.Type().IsRegular() || backupStamp(n) == "" {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		bf := consoleBackupFile{Name: n, Size: uint64(info.Size()), At: info.ModTime()} // #nosec G115 -- a file size
		if f, err := os.Open(filepath.Join(s.backupDir(), n)); err == nil {             // #nosec G304 -- our own folder
			head := make([]byte, len(backup.EncMagic))
			_, _ = io.ReadFull(f, head)
			bf.Encrypted = string(head) == backup.EncMagic
			_ = f.Close()
		}
		out = append(out, bf)
	}
	slices.SortFunc(out, func(a, b consoleBackupFile) int { return strings.Compare(backupStamp(b.Name), backupStamp(a.Name)) })
	return out
}

// pruneBackups keeps the newest keep backups (and removes left-over parts);
// it returns the names it deleted.
func (s *Server) pruneBackups(keep int) (gone []string) {
	list := s.localBackups()
	for i := keep; i < len(list); i++ {
		if os.Remove(filepath.Join(s.backupDir(), list[i].Name)) == nil {
			gone = append(gone, list[i].Name)
		}
	}
	if ents, err := os.ReadDir(s.backupDir()); err == nil {
		for _, e := range ents {
			if strings.HasSuffix(e.Name(), ".part") || strings.HasSuffix(e.Name(), ".tmp") {
				if info, err := e.Info(); err == nil && time.Since(info.ModTime()) > 7*time.Hour {
					_ = os.Remove(filepath.Join(s.backupDir(), e.Name()))
				}
			}
		}
	}
	return gone
}

// sftpOf opens the sealed SFTP secrets of the settings.
func (s *Server) sftpOf(b ConsoleBackupSettings) (backup.SFTP, error) {
	c := backup.SFTP{Host: b.SFTP.Host, Port: b.SFTP.Port, User: b.SFTP.User, Dir: b.SFTP.Dir, HostKey: b.SFTP.HostKey}
	var err error
	if b.SFTP.Password != "" {
		if c.Password, err = s.store.OpenSecret(sealSFTPPass, b.SFTP.Password); err != nil {
			return c, uiErr("The SFTP password cannot be read; set it again.")
		}
	}
	if b.SFTP.Key != "" {
		if c.Key, err = s.store.OpenSecret(sealSFTPKey, b.SFTP.Key); err != nil {
			return c, uiErr("The SFTP key cannot be read; set it again.")
		}
	}
	return c, nil
}

// copyBackup copies a backup to the SFTP folder. pruned are the local
// backups just deleted: before 1.14 copies had the same names, and those of
// this server go together with them.
func (s *Server) copyBackup(ctx context.Context, b ConsoleBackupSettings, name string, pruned []string) error {
	c, err := s.sftpOf(b)
	if err != nil {
		return err
	}
	f, err := os.Open(filepath.Join(s.backupDir(), name)) // #nosec G304 -- our own folder and name
	if err != nil {
		return err
	}
	defer f.Close()
	id, err := s.store.InstanceID(ctx)
	if err != nil {
		return err
	}
	return backup.UploadSFTP(ctx, c, copyPrefix(id)+strings.TrimPrefix(name, backupPrefix), copyPrefix(id), b.Keep, f, pruned...)
}

// copyPrefix starts the names of this server's copies: several servers may
// share an SFTP folder, and each deletes only its own old copies there.
func copyPrefix(instance string) string {
	sum := sha256.Sum256([]byte("watchzit-backup-copy:" + instance))
	return backupPrefix + hex.EncodeToString(sum[:4]) + "-"
}

// ---- pages

type consoleBackupData struct {
	S       ConsoleBackupSettings
	Files   []consoleBackupFile
	Hours   []int
	Running bool
	HasPass bool
	HasPw   bool
	HasKey  bool
}

func (s *Server) handleConsoleBackup(w http.ResponseWriter, r *http.Request) {
	b, err := s.consoleBackupSettings(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	hours := make([]int, 24)
	for i := range hours {
		hours[i] = i
	}
	d := &consoleBackupData{S: b, Files: s.localBackups(), Hours: hours, Running: s.backupRunning(),
		HasPass: b.Passphrase != "", HasPw: b.SFTP.Password != "", HasKey: b.SFTP.Key != ""}
	d.S.Passphrase, d.S.SFTP.Password, d.S.SFTP.Key = "", "", ""
	s.render(w, r, http.StatusOK, "consolebackup", &Page{Title: "Console backup", Nav: "settings", Data: d})
}

func (s *Server) handleConsoleBackupSave(w http.ResponseWriter, r *http.Request) {
	const back = "/settings/console-backup"
	b, err := s.consoleBackupSettings(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	// the copy leaves the server with the stored passwords of the devices:
	// new SFTP copies need a passphrase (a set-up from before keeps working,
	// with a warning on the page, until the passphrase is removed or it is
	// pointed somewhere else: another host, user, port or folder)
	wasCopying, hadPass := b.SFTP.Enabled, b.Passphrase != ""
	wasOn, wasHour := b.Enabled, b.Hour
	oldTarget := sftpTarget(b)
	b.Enabled = r.FormValue("enabled") == "1"
	b.Hour, _ = strconv.Atoi(r.FormValue("hour"))
	b.Keep, _ = strconv.Atoi(r.FormValue("keep"))
	if b.Hour < 0 || b.Hour > 23 || b.Keep < 1 || b.Keep > 90 {
		s.redirectErr(w, r, back, "Keep 1–90 backups.")
		return
	}
	if b.Enabled && (!wasOn || b.Hour != wasHour) {
		b.SetAt = s.now()
	}
	switch p := r.FormValue("passphrase"); {
	case r.FormValue("passphrase_clear") == "1":
		b.Passphrase = ""
	case p != "":
		if len(p) < 12 {
			s.redirectErr(w, r, back, "The passphrase needs at least 12 characters.")
			return
		}
		if p != r.FormValue("passphrase2") {
			s.redirectErr(w, r, back, "The passphrases do not match.")
			return
		}
		b.Passphrase = s.store.SealSecret(sealBackupKey, p)
	}
	b.MailTo = strings.TrimSpace(r.FormValue("mail_to"))
	if b.MailTo != "" {
		if _, err := parseRecipients(b.MailTo); err != nil {
			s.redirectErr(w, r, back, s.errText(r, err))
			return
		}
	}
	b.SFTP.Enabled = r.FormValue("sftp_enabled") == "1"
	host := strings.TrimSpace(r.FormValue("sftp_host"))
	if host != b.SFTP.Host {
		b.SFTP.HostKey = "" // another server: trust its key again
	}
	b.SFTP.Host = host
	b.SFTP.Port, _ = strconv.Atoi(r.FormValue("sftp_port"))
	b.SFTP.User = strings.TrimSpace(r.FormValue("sftp_user"))
	b.SFTP.Dir = strings.TrimSpace(r.FormValue("sftp_dir"))
	if pw := r.FormValue("sftp_password"); pw != "" {
		b.SFTP.Password = s.store.SealSecret(sealSFTPPass, pw)
	} else if r.FormValue("sftp_password_clear") == "1" {
		b.SFTP.Password = ""
	}
	if k := strings.TrimSpace(r.FormValue("sftp_key")); k != "" {
		b.SFTP.Key = s.store.SealSecret(sealSFTPKey, k+"\n")
	} else if r.FormValue("sftp_key_clear") == "1" {
		b.SFTP.Key = ""
	}
	if b.SFTP.Port == 0 {
		b.SFTP.Port = 22
	}
	legacy := wasCopying && !hadPass && sftpTarget(b) == oldTarget
	if b.SFTP.Enabled && b.Passphrase == "" && !legacy {
		s.redirectErr(w, r, back, "The SFTP copy needs a backup passphrase: the backup holds the stored passwords of the devices.")
		return
	}
	if b.SFTP.Enabled && (b.SFTP.Host == "" || b.SFTP.User == "" || (b.SFTP.Password == "" && b.SFTP.Key == "") || b.SFTP.Port < 1 || b.SFTP.Port > 65535) {
		s.redirectErr(w, r, back, "The SFTP copy needs a server, a user and a password or key.")
		return
	}
	if strings.ContainsAny(b.SFTP.Host+b.SFTP.User+b.SFTP.Dir, "\r\n\x00") {
		s.redirectErr(w, r, back, "Unknown action.")
		return
	}
	// a backup may have finished meanwhile: its outcome stays
	saved := b
	fresh := defaultConsoleBackup()
	err = s.store.UpdateSetting(r.Context(), settingConsoleBackup, &fresh, func() error {
		saved.LastRun, saved.LastOK, saved.LastError, saved.LastFile, saved.LastSize, saved.LastCopy = fresh.LastRun, fresh.LastOK, fresh.LastError, fresh.LastFile, fresh.LastSize, fresh.LastCopy
		fresh = saved
		return nil
	})
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	_ = s.store.Audit(r.Context(), userFrom(r).Username, clientIP(r), "settings.backup", "settings",
		fmt.Sprintf("console backup: daily %v at %02d:00, keep %d, encrypted %v, SFTP %v %s", b.Enabled, b.Hour, b.Keep, b.Passphrase != "", b.SFTP.Enabled, b.SFTP.Host))
	if b.SFTP.Enabled && b.SFTP.HostKey == "" {
		s.redirect(w, r, back, "Saved. Test the SFTP connection to trust the server's key.")
		return
	}
	s.redirect(w, r, back, "Saved.")
}

func (s *Server) handleConsoleBackupRun(w http.ResponseWriter, r *http.Request) {
	if !s.startBackup(userFrom(r).Username) {
		s.redirectErr(w, r, "/settings/console-backup", "A backup is running already.")
		return
	}
	s.redirect(w, r, "/settings/console-backup", "The backup runs; this page shows the result when it is done.")
}

// handleConsoleBackupTest connects to the SFTP folder; the first successful test
// trusts the server's host key (the administrator sees its fingerprint).
func (s *Server) handleConsoleBackupTest(w http.ResponseWriter, r *http.Request) {
	const back = "/settings/console-backup"
	b, err := s.consoleBackupSettings(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	c, err := s.sftpOf(b)
	if err != nil {
		s.redirectErr(w, r, back, s.errText(r, err))
		return
	}
	if c.Host == "" {
		s.redirectErr(w, r, back, "Save the SFTP server first.")
		return
	}
	trust := r.FormValue("trust") == "1"
	if trust {
		c.HostKey = r.FormValue("fingerprint")
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	fp, err := backup.TestSFTP(ctx, c)
	var hk *backup.ErrHostKey
	switch {
	case errors.As(err, &hk) && b.SFTP.HostKey == "" && !trust:
		s.render(w, r, http.StatusOK, "backuptrust", &Page{Title: "Console backup", Nav: "settings", Data: map[string]string{"Host": c.Host, "Fingerprint": hk.Fingerprint}})
		return
	case err != nil:
		s.redirectErr(w, r, back, s.errText(r, uiErrf("SFTP test failed: %v", err)))
		return
	}
	if b.SFTP.HostKey != fp {
		fresh := defaultConsoleBackup() // keep settings saved meanwhile
		err := s.store.UpdateSetting(r.Context(), settingConsoleBackup, &fresh, func() error {
			if fresh.SFTP.Host != b.SFTP.Host || fresh.SFTP.Port != b.SFTP.Port {
				return store.ErrConflict
			}
			fresh.SFTP.HostKey = fp
			return nil
		})
		if errors.Is(err, store.ErrConflict) {
			s.redirect(w, r, back, "") // another server by now: test that one
			return
		}
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		_ = s.store.Audit(r.Context(), userFrom(r).Username, clientIP(r), "settings.backup", "settings", "trusted the SFTP host key "+fp+" of "+c.Host)
	}
	s.redirect(w, r, back, "The SFTP folder works.")
}

// backupByName finds a local backup by its name (only names from the list).
func (s *Server) backupByName(name string) *consoleBackupFile {
	for _, f := range s.localBackups() {
		if f.Name == name {
			return &f
		}
	}
	return nil
}

func (s *Server) handleConsoleBackupDownload(w http.ResponseWriter, r *http.Request) {
	f := s.backupByName(r.PathValue("name"))
	if f == nil {
		s.notFound(w, r)
		return
	}
	file, err := os.Open(filepath.Join(s.backupDir(), f.Name)) // #nosec G304 -- a name from our own list
	if err != nil {
		s.notFound(w, r)
		return
	}
	defer file.Close()
	_ = s.store.Audit(r.Context(), userFrom(r).Username, clientIP(r), "backup.download", "settings", "downloaded the console backup "+f.Name)
	// a backup with the metric history is large: over a slow line it takes
	// far longer than the server's usual write timeout
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(downloadTime(f.Size)))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": f.Name}))
	w.Header().Set("Content-Length", strconv.FormatUint(f.Size, 10))
	_, _ = io.Copy(w, file)
}

// downloadTime is how long a download of size bytes may take: ten minutes
// plus the time at 64 KiB/s, at most a day.
func downloadTime(size uint64) time.Duration {
	return min(10*time.Minute+time.Duration(size>>16)*time.Second, 24*time.Hour) // #nosec G115 -- size>>16 is far below the int64 range
}

func (s *Server) handleConsoleBackupDelete(w http.ResponseWriter, r *http.Request) {
	f := s.backupByName(r.FormValue("name"))
	if f == nil {
		s.redirectErr(w, r, "/settings/console-backup", "Unknown action.")
		return
	}
	if err := os.Remove(filepath.Join(s.backupDir(), f.Name)); err != nil {
		s.redirectErr(w, r, "/settings/console-backup", s.errText(r, err))
		return
	}
	_ = s.store.Audit(r.Context(), userFrom(r).Username, clientIP(r), "backup.delete", "settings", "deleted the console backup "+f.Name)
	s.redirect(w, r, "/settings/console-backup", "Deleted.")
}

// LastBytes is the size of the last backup, for the page.
func (b ConsoleBackupSettings) LastBytes() uint64 { return uint64(max(b.LastSize, 0)) } // #nosec G115 -- non-negative

// backupStamp is the time part (YYYYMMDD-HHMMSS) of a backup's file name,
// or "" when the name is not one of a backup.
func backupStamp(n string) string {
	for _, p := range []string{backupPrefix} {
		rest, ok := strings.CutPrefix(n, p)
		if !ok {
			continue
		}
		for _, ext := range []string{backup.Ext} {
			if stamp, ok := strings.CutSuffix(rest, ext); ok {
				return stamp
			}
		}
	}
	return ""
}

// sftpTarget is where an SFTP copy goes: host, user, port and folder.
func sftpTarget(b ConsoleBackupSettings) string {
	c := b.SFTP
	port := c.Port
	if port == 0 {
		port = 22
	}
	return strings.Join([]string{c.Host, c.User, strconv.Itoa(port), c.Dir}, "\x00")
}
