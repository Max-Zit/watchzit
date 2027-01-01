package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/max-zit/watchzit/internal/cfgbackup"
	"github.com/max-zit/watchzit/internal/store"
)

// Configuration backups of network devices: read over SSH every night (and
// on demand), kept as versions when something changed, compared line by
// line. Configurations hold secrets, so only operators and administrators
// see them.

const settingConfigBackup = "config_backup"

// ConfigBackupSettings: when the nightly backups run and how many versions
// are kept per device.
type ConfigBackupSettings struct {
	Hour int    `json:"hour"`
	Keep int    `json:"keep"`
	Last string `json:"last,omitempty"` // the day of the last nightly run
}

func (s *Server) configBackupSettings(ctx context.Context) (ConfigBackupSettings, error) {
	c := ConfigBackupSettings{Hour: 2, Keep: 50}
	err := s.store.GetSetting(ctx, settingConfigBackup, &c)
	return c, err
}

// FetchConfig reads configurations (tests replace it).
var FetchConfig = cfgbackup.Fetch

// backupDevice reads the configuration of one device and stores it when it
// changed; changes and failures also go to the device's log.
func (s *Server) backupDevice(ctx context.Context, b *store.DeviceBackup) (changed bool, err error) {
	changed, _, err = s.backupWhole(ctx, b, false)
	return changed, err
}

// errIncomplete: a network action needs the whole configuration; the
// backups keep what came, marked as incomplete.
var errIncomplete = fmt.Errorf("the device did not send the whole configuration")

// backupWhole is backupDevice that also returns what was read. With whole
// set, a configuration that was not read to its end is not stored; without
// it, one that surely lacks a part is stored as incomplete. Both return
// errIncomplete.
func (s *Server) backupWhole(ctx context.Context, b *store.DeviceBackup, whole bool) (changed bool, text string, err error) {
	res, err := FetchConfig(ctx, cfgbackup.Target{Address: b.Address, Port: b.Port, User: b.User, Password: b.Secret, Key: b.Key,
		HostKey: b.HostKey, Method: b.Method, Command: b.Command})
	now := s.now()
	hostKey := ""
	if res != nil {
		hostKey = res.HostKey
	}
	if err == nil && whole && (res.Incomplete || !cfgbackup.Complete(b.Method, res.Text)) {
		err = errIncomplete
	}
	var last *store.ConfigVersion
	h, same, cut := "", false, false
	if err == nil {
		if last, err = s.store.LatestConfig(ctx, b.DeviceID); err != nil {
			return false, "", err
		}
		h = cfgbackup.Fingerprint(b.Method, res.Text)
		// (a firewall read with an own command before: the content again)
		same = last != nil && (last.Hash == h || cfgbackup.IsXML(b.Method) && cfgbackup.Fingerprint(b.Method, last.Content) == h)
		before := ""
		if last != nil && b.HostKey != "" {
			// (without a saved host key another device may answer now: how the
			// configurations of the one before ended says nothing)
			before = last.Content
		}
		cut = !same && cfgbackup.CutShort(b.Method, res, before)
	}
	if cut {
		_ = s.store.BackupRan(ctx, b.DeviceID, now, hostKey, errIncomplete)
	} else {
		_ = s.store.BackupRan(ctx, b.DeviceID, now, hostKey, err)
	}
	logMsg := func(sev int, text string) {
		_ = s.store.AddLogs(ctx, []store.LogMessage{{At: now, DeviceID: b.DeviceID, Source: netip.IPv4Unspecified(), Kind: store.LogSyslog, Facility: -1, Severity: sev,
			Host: "watchzit", Tag: "config-backup", Message: text}})
	}
	if err != nil {
		logMsg(3, "configuration backup failed: "+err.Error())
		return false, "", err
	}
	if same {
		return false, res.Text, nil
	}
	v := store.ConfigVersion{DeviceID: b.DeviceID, At: now, Hash: h, Content: res.Text, Method: b.Method, Incomplete: cut}
	if last != nil {
		_, v.Added, v.Removed = cfgbackup.Diff(last.Content, res.Text)
	}
	conf, err := s.configBackupSettings(ctx)
	if err != nil {
		conf.Keep = 0 // unknown now: nothing is deleted this time
	}
	id, err := s.store.AddConfigVersion(ctx, v, conf.Keep)
	if err != nil {
		return false, "", err
	}
	if cut {
		logMsg(4, "configuration backup incomplete: "+errIncomplete.Error())
		return id != 0, res.Text, errIncomplete
	}
	if last != nil {
		logMsg(5, "configuration changed: +"+strconv.Itoa(v.Added)+" −"+strconv.Itoa(v.Removed)+" lines")
	}
	return true, res.Text, nil
}

// RunConfigBackups backs up all devices once a night at the set hour.
func (s *Server) RunConfigBackups(ctx context.Context) {
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.NightlyBackups(ctx)
		}
	}
}

// NightlyBackups runs the backups if it is their hour and they did not run
// today. Each device remembers its night: after a restart in the middle the
// others are still done.
func (s *Server) NightlyBackups(ctx context.Context) {
	c, err := s.configBackupSettings(ctx)
	if err != nil {
		s.log.Error("config backups", "err", err)
		return
	}
	now := s.now().Local()
	day := now.Format("2006-01-02")
	if now.Hour() < c.Hour || c.Last == day {
		return
	}
	bs, err := s.store.DeviceBackups(ctx)
	if err != nil {
		s.log.Error("config backups", "err", err)
		return
	}
	for _, b := range bs {
		if b.LastNight == day {
			continue
		}
		// noted before the read: a device that brings the server down is not
		// read again the same night
		if err := s.store.BackupNight(ctx, b.DeviceID, day); err != nil {
			s.log.Error("config backups", "device", b.Device, "err", err)
			return // again in ten minutes
		}
		_, err := s.backupDevice(ctx, b)
		if ctx.Err() != nil { // the server stops: this one and the rest after the start
			c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			if err := s.store.BackupNight(c, b.DeviceID, b.LastNight); err != nil {
				s.log.Error("config backups", "device", b.Device, "err", err)
			}
			return
		}
		if err != nil {
			s.log.Warn("config backup failed", "device", b.Device, "err", err)
		}
	}
	if err := s.store.SetSettingField(ctx, settingConfigBackup, "last", day); err != nil {
		s.log.Error("config backups", "err", err)
	}
}

// errBackupAdmin: the saved password or key of a configuration backup goes
// to whatever the backup runs, so an operator may run the backup as it is
// set up and switch it on or off, but only an administrator changes how it
// runs (method, command, user, port) or forgets the host key (which would
// let the next backup trust any machine at that address).
const errBackupAdmin = "Only an administrator can change how the backup runs or forget the host key: it uses the saved password or key."

// lockedBackup returns the backup settings of a device when they hold a
// saved password or key and the signed-in user is not an administrator
// (nil: the user may change them). A read error locks too.
func (s *Server) lockedBackup(r *http.Request, dev int64) *store.DeviceBackup {
	if userFrom(r).IsAdmin() {
		return nil
	}
	b, err := s.store.DeviceBackupOf(r.Context(), dev)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return nil
	case err != nil:
		return &store.DeviceBackup{DeviceID: dev, Method: "?"}
	case b.HasSecret || b.HasKey:
		return b
	}
	return nil
}

func (s *Server) handleBackupSettings(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		s.notFound(w, r)
		return
	}
	back := "/devices/" + strconv.FormatInt(id, 10) + "#backup"
	if r.FormValue("do") == "delete" {
		ops, _ := s.store.DeviceOpsOf(r.Context(), id)
		if err := s.store.DeleteDeviceBackup(r.Context(), id); err != nil {
			s.serverError(w, r, err)
			return
		}
		s.audit(r, "backup.delete", "device:"+strconv.FormatInt(id, 10), "configuration backups switched off")
		s.auditOpsOff(r, id, ops, "the configuration backup and its host key were removed")
		s.redirect(w, r, back, "Saved.")
		return
	}
	b := store.DeviceBackup{DeviceID: id, Enabled: r.FormValue("enabled") == "1", Method: r.FormValue("method"), Port: formInt(r, "port"),
		User: r.FormValue("user"), Secret: r.FormValue("secret"), Key: strings.TrimSpace(r.FormValue("key")), Command: r.FormValue("command")}
	// an operator who replaces every saved credential brings their own
	ownSecret := b.Secret != "" || r.FormValue("clear_secret") == "1"
	ownKey := b.Key != "" || r.FormValue("clear_key") == "1"
	if old := s.lockedBackup(r, id); old != nil && !((ownSecret || !old.HasSecret) && (ownKey || !old.HasKey)) {
		if b.Method != old.Method || b.Port != old.Port || strings.TrimSpace(b.User) != old.User ||
			(b.Method == "command" && strings.TrimSpace(b.Command) != old.Command) {
			s.redirectErr(w, r, back, errBackupAdmin)
			return
		}
	}
	if err := s.store.SaveDeviceBackup(r.Context(), b, r.FormValue("clear_secret") == "1", r.FormValue("clear_key") == "1"); err != nil {
		s.redirectErr(w, r, back, storeErr(err))
		return
	}
	s.audit(r, "backup.settings", "device:"+strconv.FormatInt(id, 10), "configuration backup: %s as %s on port %d (enabled %v)", b.Method, b.User, b.Port, b.Enabled)
	s.redirect(w, r, back, "Saved.")
}

func (s *Server) handleBackupRun(w http.ResponseWriter, r *http.Request) {
	lang := s.lang(r, userFrom(r))
	id, ok := pathID(r, "id")
	if !ok {
		s.notFound(w, r)
		return
	}
	back := "/devices/" + strconv.FormatInt(id, 10) + "#backup"
	if r.FormValue("do") == "forget-key" {
		if s.lockedBackup(r, id) != nil {
			s.redirectErr(w, r, back, errBackupAdmin)
			return
		}
		ops, _ := s.store.DeviceOpsOf(r.Context(), id)
		_ = s.store.ForgetHostKey(r.Context(), id)
		s.audit(r, "backup.hostkey", "device:"+strconv.FormatInt(id, 10), "saved SSH host key forgotten")
		s.auditOpsOff(r, id, ops, "the SSH host key was forgotten")
		s.redirect(w, r, back, "The next backup saves the host key it sees.")
		return
	}
	b, err := s.store.DeviceBackupOf(r.Context(), id)
	if err != nil {
		s.redirectErr(w, r, back, "Set up the backup first.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	changed, err := s.backupDevice(ctx, b)
	s.audit(r, "backup.run", "device:"+strconv.FormatInt(id, 10), "configuration backup: changed %v, %s", changed, errText(err))
	if err != nil {
		if errors.Is(err, errIncomplete) {
			s.redirectErr(w, r, back, "The device did not send its whole configuration. What it sent was saved, marked as incomplete.")
			return
		}
		if errors.Is(err, cfgbackup.ErrHostKey) {
			s.redirectErr(w, r, back, "The SSH host key of the device changed. If that was expected (new device or firmware), forget the saved key and back up again.")
			return
		}
		if errors.Is(err, cfgbackup.ErrAuth) {
			s.redirectErr(w, r, back, "The device refused the user, password or key. Check them in the settings below.")
			return
		}
		s.redirectErr(w, r, back, translate(lang, "The backup failed: %s", err.Error()))
		return
	}
	if changed {
		s.redirect(w, r, back, "A new version of the configuration was saved.")
		return
	}
	s.redirect(w, r, back, "The configuration has not changed.")
}

type configData struct {
	D       *store.Device
	V, Prev *store.ConfigVersion
	Diff    []cfgbackup.Line
	Full    bool
}

func (s *Server) handleConfigVersion(w http.ResponseWriter, r *http.Request) {
	dev, ok1 := pathID(r, "id")
	vid, err := strconv.ParseInt(r.PathValue("v"), 10, 64)
	if !ok1 || err != nil {
		s.notFound(w, r)
		return
	}
	d, err := s.store.DeviceByID(r.Context(), dev)
	if err != nil {
		s.notFound(w, r)
		return
	}
	full := r.FormValue("full") == "1"
	cur, prev, diff, err := s.configWithDiff(r.Context(), dev, vid, r.FormValue("download") != "1", full)
	if r.Context().Err() != nil {
		return // the browser is gone
	}
	if err != nil {
		s.notFound(w, r)
		return
	}
	if r.FormValue("download") == "1" {
		s.audit(r, "backup.view", "device:"+strconv.FormatInt(dev, 10), "configuration version %d downloaded", vid)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		ext := ".txt"
		if cfgbackup.IsXML(cur.Method) {
			ext = ".xml" // as the firewall wants it for a restore
		}
		w.Header().Set("Content-Disposition", `attachment; filename="`+safeFileName(d.Name)+"-"+cur.At.Format("20060102-1504")+ext+`"`)
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(cur.Content))
		return
	}
	data := &configData{D: d, V: cur, Prev: prev, Diff: diff, Full: full || prev == nil}
	s.audit(r, "backup.view", "device:"+strconv.FormatInt(dev, 10), "configuration version %d viewed", vid)
	s.render(w, r, http.StatusOK, "config", &Page{Title: d.Name, Nav: "devices", Data: data})
}

// configWithDiff loads a version with the one before and, with compare, their
// comparison (whole when full is set). Both can be large: one at a time, as
// for the API.
func (s *Server) configWithDiff(ctx context.Context, dev, id int64, compare, full bool) (cur, prev *store.ConfigVersion, diff []cfgbackup.Line, err error) {
	done, err := configTurn(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	defer done()
	cur, prev, err = s.store.ConfigVersionByID(ctx, dev, id)
	if err != nil || prev == nil || !compare {
		return cur, prev, nil, err
	}
	diff, _, _ = cfgbackup.Diff(prev.Content, cur.Content)
	if !full {
		diff = cfgbackup.Context(diff, 3)
	}
	return cur, prev, diff, nil
}

// safeFileName keeps letters, digits, dots and dashes.
func safeFileName(s string) string {
	var b strings.Builder
	for _, c := range s {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_' {
			b.WriteRune(c)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "config"
	}
	return b.String()
}
