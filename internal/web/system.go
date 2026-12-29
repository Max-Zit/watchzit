package web

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/max-zit/watchzit/internal/helper"
	"github.com/max-zit/watchzit/internal/update"
)

// The parts of the server's own system the console manages through the
// root helper (Linux packages): the time zone, the appliance's network, a
// restart for new ports, and new WatchZit versions.

// helperOK reports whether this installation has the root helper.
func (s *Server) helperOK() bool {
	if s.HelperAvailable != nil {
		return s.HelperAvailable()
	}
	return helper.Available()
}

// restarts tells whether a request stops or restarts the console (new
// network settings can cut it off from the devices).
func restarts(action string) bool {
	switch action {
	case helper.ActionUpdate, helper.ActionTimeZone, helper.ActionNetwork, helper.ActionRestart, helper.ActionOSUpgrade, helper.ActionReboot:
		return true
	}
	return false
}

// restartPending: the helper has, or is about to get, work that may restart
// the console, so no network action starts now and no other request is
// taken. (Looking for updates of the system does not count: it may take a
// while and starts by itself.)
func (s *Server) restartPending() bool {
	if s.DataDir == "" {
		return false
	}
	r := helper.Running(s.DataDir)
	return helper.Pending(s.DataDir) || r != nil && restarts(r.Action)
}

// submit hands a request to the root helper. Nothing restarts the console
// while a network action runs on a device.
func (s *Server) submit(r *http.Request, req helper.Request) error {
	if !s.helperOK() || s.DataDir == "" {
		return uiErr("This installation has no WatchZit helper (it comes with the Linux packages). Change it on the server itself.")
	}
	if s.restartPending() {
		return uiErr("The server is still busy with the previous request. Try again in a minute.")
	}
	if restarts(req.Action) {
		if n, err := s.store.NetOpsRunning(r.Context()); err != nil || n > 0 {
			return uiErr("A network action is running on a device. Try again when it has ended (it takes at most an hour).")
		}
	}
	req.RequestedBy = userFrom(r).Username
	return helper.Submit(s.DataDir, req)
}

// lastHelperResult is the result of the last request, if any.
func (s *Server) lastHelperResult() *helper.Result {
	if s.DataDir == "" {
		return nil
	}
	res, err := helper.ReadResult(s.DataDir)
	if err != nil {
		return nil
	}
	return res
}

// ---- time zone

// timeZones lists the zone names of the system (zone1970.tab), else a few.
func timeZones() []string {
	f, err := os.Open("/usr/share/zoneinfo/zone1970.tab")
	if err != nil {
		return []string{"UTC", "Europe/Belgrade", "Europe/Berlin", "Europe/London", "America/New_York"}
	}
	defer f.Close()
	set := map[string]bool{"UTC": true}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		l := sc.Text()
		if strings.HasPrefix(l, "#") {
			continue
		}
		if p := strings.Split(l, "\t"); len(p) >= 3 && helper.ValidTimeZone(p[2]) == nil {
			set[p[2]] = true
		}
	}
	out := make([]string, 0, len(set))
	for z := range set {
		out = append(out, z)
	}
	sort.Strings(out)
	return out
}

func (s *Server) handleTimeZone(w http.ResponseWriter, r *http.Request) {
	z := strings.TrimSpace(r.FormValue("timezone"))
	if err := helper.ValidTimeZone(z); err != nil {
		s.redirectErr(w, r, "/settings/version", "Choose a time zone from the list.")
		return
	}
	if err := s.submit(r, helper.Request{Action: helper.ActionTimeZone, TimeZone: z}); err != nil {
		s.redirectErr(w, r, "/settings/version", err.Error())
		return
	}
	s.audit(r, "settings.timezone", "settings", "time zone of the server set to %s", z)
	s.redirect(w, r, "/settings/version", "The time zone is being set; the console restarts and is back in a few seconds.")
}

// ---- restart (new ports)

func (s *Server) handleRestart(w http.ResponseWriter, r *http.Request) {
	if err := s.submit(r, helper.Request{Action: helper.ActionRestart}); err != nil {
		s.redirectErr(w, r, "/settings/version", err.Error())
		return
	}
	s.audit(r, "server.restart", "settings", "console restarted from the console (listen addresses %s / %s)", s.RunningMgmt, s.RunningAgent)
	s.redirect(w, r, "/settings/version", "The console restarts and is back in a few seconds; if you changed its port, open it on the new port.")
}

// ---- network of the appliance

// serverNetwork is the current network of the server (for the page).
type serverNetwork struct {
	Appliance bool
	Interface string
	Addresses []string
	Hostname  string
	Config    helper.NetworkConfig
	Saved     bool // WatchZit's network file exists
}

func readServerNetwork() serverNetwork {
	n := serverNetwork{Appliance: helper.IsAppliance("")}
	n.Hostname, _ = os.Hostname()
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 || i.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil {
				if n.Interface == "" {
					n.Interface = i.Name
				}
				n.Addresses = append(n.Addresses, ipn.String())
			}
		}
	}
	n.Config.DHCP = true
	if b, err := os.ReadFile(helper.NetworkFile); err == nil {
		n.Saved = true
		for _, l := range strings.Split(string(b), "\n") {
			k, v, _ := strings.Cut(strings.TrimSpace(l), "=")
			switch k {
			case "Address":
				n.Config.DHCP, n.Config.Address = false, v
			case "Gateway":
				n.Config.Gateway = v
			case "DNS":
				n.Config.DNS = append(n.Config.DNS, v)
			}
		}
	}
	n.Config.Hostname = n.Hostname
	return n
}

func (s *Server) handleServerNetwork(w http.ResponseWriter, r *http.Request) {
	if !helper.IsAppliance("") {
		s.redirectErr(w, r, "/settings/version", "The network of this server is managed by its operating system; it can be changed here only on the WatchZit appliance.")
		return
	}
	c := helper.NetworkConfig{DHCP: r.FormValue("ipmode") == "dhcp", Hostname: strings.TrimSpace(r.FormValue("hostname"))}
	if !c.DHCP {
		c.Address = strings.TrimSpace(r.FormValue("address"))
		c.Gateway = strings.TrimSpace(r.FormValue("gateway"))
		for _, d := range strings.FieldsFunc(r.FormValue("dns"), func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }) {
			c.DNS = append(c.DNS, strings.TrimSpace(d))
		}
	}
	if err := c.Validate(); err != nil {
		s.redirectErr(w, r, "/settings/version", sentence(err.Error()))
		return
	}
	if err := s.submit(r, helper.Request{Action: helper.ActionNetwork, Network: &c}); err != nil {
		s.redirectErr(w, r, "/settings/version", err.Error())
		return
	}
	what := "DHCP"
	if !c.DHCP {
		what = c.Address + " via " + c.Gateway + ", DNS " + strings.Join(c.DNS, " ")
	}
	s.audit(r, "settings.server-network", "settings", "server network: %s, name %s", what, c.Hostname)
	s.redirect(w, r, "/settings/version", "The network settings are being applied. If the address changed, open the console on the new address; settings that cut the server off are undone after 30 seconds.")
}

// sentence makes a helper message ("enter …") a sentence for the page.
func sentence(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:] + "."
}

// ---- WatchZit updates

const settingUpdates = "server_updates"

// UpdateSettings: automatic installation of new versions.
type UpdateSettings struct {
	Auto bool `json:"auto"`
	Hour int  `json:"hour"` // server time, 0–23
	// Channel is "" (official releases) or "testing" (release candidates).
	Channel string `json:"channel,omitempty"`
}

// updateState is the last check for a new version.
type updateState struct {
	mu      sync.Mutex
	checked time.Time
	latest  *update.Manifest
	err     string
}

// updateChannel is the chosen update channel ("" or "testing").
func (s *Server) updateChannel(ctx context.Context) string {
	var u UpdateSettings
	_ = s.store.GetSetting(ctx, settingUpdates, &u)
	if u.Channel == "testing" {
		return u.Channel
	}
	return ""
}

// updateSource is where new versions come from: WATCHZIT_UPDATE_SOURCE,
// else the chosen channel.
func (s *Server) updateSource(ctx context.Context) string {
	if v := os.Getenv("WATCHZIT_UPDATE_SOURCE"); v != "" {
		return v
	}
	return update.ChannelSource(s.updateChannel(ctx))
}

// updateCheckEvery is how often the console asks the update source.
const updateCheckEvery = 6 * time.Hour

// settingUpdateCheck keeps the last check across restarts, so a restart
// does not ask the update source again before six hours have passed.
const settingUpdateCheck = "server_update_check"

// savedUpdateCheck is the last check as stored in the settings. The
// manifest was verified against the release keys when it was fetched.
type savedUpdateCheck struct {
	Checked time.Time        `json:"checked"`
	Source  string           `json:"source"`
	Latest  *update.Manifest `json:"latest,omitempty"`
	Err     string           `json:"err,omitempty"`
}

// CheckUpdate looks for a newer signed release.
func (s *Server) CheckUpdate(ctx context.Context) {
	src := s.updateSource(ctx)
	m, _, _, err := update.Fetch(ctx, &http.Client{Timeout: 30 * time.Second}, src, "")
	s.upd.mu.Lock()
	s.upd.checked = s.now()
	if err != nil {
		s.upd.err = err.Error()
	} else {
		s.upd.err, s.upd.latest = "", m
	}
	saved := savedUpdateCheck{Checked: s.upd.checked, Source: src, Latest: s.upd.latest, Err: s.upd.err}
	s.upd.mu.Unlock()
	if err := s.store.SetSetting(ctx, settingUpdateCheck, saved); err != nil {
		s.log.Warn("saving the update check", "err", err)
	}
}

// loadUpdateCheck restores the last check after a restart. It returns when
// the next check is due: now when there was none, when it is older than
// six hours or when it asked another source.
func (s *Server) loadUpdateCheck(ctx context.Context) time.Time {
	var saved savedUpdateCheck
	if err := s.store.GetSetting(ctx, settingUpdateCheck, &saved); err != nil || saved.Checked.IsZero() || saved.Source != s.updateSource(ctx) {
		return s.now()
	}
	s.upd.mu.Lock()
	if s.upd.checked.IsZero() {
		s.upd.checked, s.upd.latest, s.upd.err = saved.Checked, saved.Latest, saved.Err
	}
	s.upd.mu.Unlock()
	return nextUpdateCheck(saved.Checked, s.now())
}

// nextUpdateCheck is when the check after one at last is due: six hours
// later, or now when that time has passed (or last lies in the future).
func nextUpdateCheck(last, now time.Time) time.Time {
	next := last.Add(updateCheckEvery)
	if !next.After(now) || last.After(now) {
		return now
	}
	return next
}

// RunUpdates checks for new versions every six hours and installs them in
// the chosen hour when automatic updates are on. After a restart it asks
// the source only when the last check is six hours old.
func (s *Server) RunUpdates(ctx context.Context) {
	first := time.NewTimer(s.loadUpdateCheck(ctx).Sub(s.now()))
	defer first.Stop()
	var t <-chan time.Time
	hourly := time.NewTicker(time.Hour)
	defer hourly.Stop()
	var again <-chan time.Time // an installation waits for a network action
	for {
		select {
		case <-ctx.Done():
			return
		case <-again:
			again = nil
			if s.autoInstall(ctx) {
				again = time.After(time.Minute)
			}
		case <-first.C:
			s.CheckUpdate(ctx)
			tick := time.NewTicker(updateCheckEvery)
			defer tick.Stop()
			t = tick.C
		case <-t:
			s.CheckUpdate(ctx)
		case <-hourly.C:
			var u UpdateSettings
			_ = s.store.GetSetting(ctx, settingUpdates, &u)
			if s.now().Hour() == u.Hour && s.autoInstall(ctx) {
				again = time.After(time.Minute)
			}
		}
	}
}

// autoInstall installs a newer version when automatic updates are on. It
// returns true when that has to wait for a network action on a device.
func (s *Server) autoInstall(ctx context.Context) (wait bool) {
	var u UpdateSettings
	_ = s.store.GetSetting(ctx, settingUpdates, &u)
	s.upd.mu.Lock()
	latest := s.upd.latest
	s.upd.mu.Unlock()
	if !u.Auto || latest == nil || !update.Newer(latest.Version, s.Version) || !s.helperOK() || s.restartPending() {
		return false
	}
	// It was rolled back once and would be again, every night: a person
	// installs it, or the next version comes.
	if f := s.failedUpdate(); f != nil && f.Version == latest.Version {
		s.log.Warn("the newest version is not installed automatically: its installation was rolled back before", "version", f.Version, "at", f.At)
		return false
	}
	if n, err := s.store.NetOpsRunning(ctx); err != nil || n > 0 {
		return true
	}
	if err := helper.Submit(s.DataDir, helper.Request{Action: helper.ActionUpdate, Version: latest.Version, Channel: u.Channel, RequestedBy: "automatic"}); err == nil {
		_ = s.store.Audit(ctx, "-", "local", "server.update", "settings", "automatic installation of WatchZit "+latest.Version+" started")
	}
	return false
}

// failedUpdate is the version the helper rolled back last (nil: none, or
// one was installed since).
func (s *Server) failedUpdate() *helper.FailedUpdate {
	f, err := helper.ReadFailedUpdate(s.DataDir)
	if err != nil {
		return nil
	}
	return f
}

type versionData struct {
	Failed     *helper.FailedUpdate // the version on offer was rolled back
	Version    string
	Latest     *update.Manifest
	Newer      bool
	Checked    time.Time
	CheckErr   string
	S          UpdateSettings
	Hours      []int
	HelperOK   bool
	Container  bool
	Pending    bool
	Last       *helper.Result
	Source     string
	Unofficial bool
	Zones      []string
	Zone       string
	Net        serverNetwork
	OS         *helper.OSStatus // operating system updates (from the helper)
	OSLast     *helper.Result   // the last SSH, OS or reboot request
	SSH        helper.SSHConfig
	Firmware   FirmwareSettings // looking up the newest RouterOS version
	FwCheck    firmwareCheck
}

func (s *Server) handleVersion(w http.ResponseWriter, r *http.Request) {
	d := &versionData{Version: s.Version, HelperOK: s.helperOK(), Container: s.Container, Source: s.updateSource(r.Context())}
	if d.HelperOK {
		d.Zones, d.Zone, d.Net = timeZones(), helper.SystemTimeZone(""), readServerNetwork()
		d.SSH = helper.ReadSSH("")
		if s.DataDir != "" {
			d.OS, _ = helper.ReadOSStatus(s.DataDir)
			// the status is refreshed by itself when it is older than half a day
			if (d.OS == nil || time.Since(d.OS.Checked) > 12*time.Hour) && !s.restartPending() {
				_ = helper.Submit(s.DataDir, helper.Request{Action: helper.ActionOSStatus, RequestedBy: "console"})
			}
			if d.OS != nil {
				d.SSH.Enabled = d.OS.SSHRunning
			}
		}
	}
	d.Firmware, d.FwCheck = s.firmwareSettings(r.Context()), s.lastFirmwareCheck(r.Context())
	d.Unofficial = d.Source != update.DefaultSource && d.Source != update.TestingSource
	_ = s.store.GetSetting(r.Context(), settingUpdates, &d.S)
	for h := 0; h < 24; h++ {
		d.Hours = append(d.Hours, h)
	}
	s.upd.mu.Lock()
	d.Latest, d.Checked, d.CheckErr = s.upd.latest, s.upd.checked, s.upd.err
	s.upd.mu.Unlock()
	d.Newer = d.Latest != nil && update.Newer(d.Latest.Version, s.Version)
	if f := s.failedUpdate(); f != nil && d.Newer && f.Version == d.Latest.Version {
		d.Failed = f
	}
	if s.DataDir != "" {
		r := helper.Running(s.DataDir)
		d.Pending = helper.Pending(s.DataDir) || r != nil && r.Action == helper.ActionUpdate
	}
	if res := s.lastHelperResult(); res != nil {
		switch res.Action {
		case helper.ActionUpdate:
			d.Last = res
		case helper.ActionSSH, helper.ActionOSStatus, helper.ActionOSAuto, helper.ActionOSUpgrade, helper.ActionReboot:
			d.OSLast = res
		}
	}
	s.render(w, r, http.StatusOK, "version", &Page{Title: "Updates and server", Nav: "settings", Data: d})
}

func (s *Server) handleVersionCheck(w http.ResponseWriter, r *http.Request) {
	s.CheckUpdate(r.Context())
	s.upd.mu.Lock()
	err := s.upd.err
	s.upd.mu.Unlock()
	if err != "" {
		s.redirectErr(w, r, "/settings/version", translate(s.lang(r, userFrom(r)), "The check for a new version failed: %s", err))
		return
	}
	s.redirect(w, r, "/settings/version", "Checked.")
}

// handleVersionInstall installs the version whose notes the page showed. It
// asks the update source again first: a channel keeps only its newest
// release, so the files of a version seen hours ago may be gone. When the
// source offers another version by now, the page shows that one with its
// notes instead of installing anything.
func (s *Server) handleVersionInstall(w http.ResponseWriter, r *http.Request) {
	v := r.FormValue("version")
	s.CheckUpdate(r.Context())
	s.upd.mu.Lock()
	latest, checkErr := s.upd.latest, s.upd.err
	s.upd.mu.Unlock()
	if checkErr != "" {
		s.redirectErr(w, r, "/settings/version", translate(s.lang(r, userFrom(r)), "The check for a new version failed: %s", checkErr))
		return
	}
	if latest != nil && latest.Version != v && update.Newer(latest.Version, s.Version) {
		s.redirect(w, r, "/settings/version", translate(s.lang(r, userFrom(r)), "The update source now offers WatchZit %s. Read its notes and install it from here.", latest.Version))
		return
	}
	if latest == nil || latest.Version != v || !update.Newer(v, s.Version) {
		s.redirectErr(w, r, "/settings/version", "There is no newer version to install.")
		return
	}
	if err := s.submit(r, helper.Request{Action: helper.ActionUpdate, Version: v, Channel: s.updateChannel(r.Context())}); err != nil {
		s.redirectErr(w, r, "/settings/version", err.Error())
		return
	}
	s.audit(r, "server.update", "settings", "installation of WatchZit %s started (running %s)", v, s.Version)
	s.redirect(w, r, "/settings/version", "The installation has started. The console restarts in a minute or two; reload this page then.")
}

func (s *Server) handleVersionSettings(w http.ResponseWriter, r *http.Request) {
	u := UpdateSettings{Auto: r.FormValue("auto") == "1"}
	if r.FormValue("channel") == "testing" {
		u.Channel = "testing"
	}
	changed := u.Channel != s.updateChannel(r.Context())
	u.Hour, _ = strconv.Atoi(r.FormValue("hour"))
	if u.Hour < 0 || u.Hour > 23 {
		u.Hour = 3
	}
	if err := s.store.SetSetting(r.Context(), settingUpdates, u); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "settings.server-updates", "settings", "automatic WatchZit updates: %v at %02d:00, channel %s", u.Auto, u.Hour, map[bool]string{true: "testing", false: "official"}[u.Channel == "testing"])
	if changed {
		s.CheckUpdate(r.Context())
	}
	s.redirect(w, r, "/settings/version", "Saved.")
}

// ---- operating system updates, server restart and SSH

// handleOS asks the helper for an operating system task: refresh the
// status, automatic security updates on or off, install all updates, or
// restart the server.
func (s *Server) handleOS(w http.ResponseWriter, r *http.Request) {
	const back = "/settings/version#os"
	req := helper.Request{}
	lang := s.lang(r, userFrom(r))
	msg := ""
	switch r.FormValue("do") {
	case "status":
		req.Action, msg = helper.ActionOSStatus, translate(lang, "Looking for operating system updates; reload the page in a minute.")
	case "auto-on", "auto-off":
		req.Action, req.Enable = helper.ActionOSAuto, r.FormValue("do") == "auto-on"
		msg = translate(lang, "Saved; reload the page in a minute.")
	case "upgrade":
		req.Action, msg = helper.ActionOSUpgrade, translate(lang, "The operating system updates are being installed; reload the page in a few minutes.")
	case "reboot":
		req.Action, msg = helper.ActionReboot, translate(lang, "The server restarts; the console is back in a minute or two.")
	default:
		s.redirectErr(w, r, back, "Unknown action.")
		return
	}
	if err := s.submit(r, req); err != nil {
		s.redirectErr(w, r, back, err.Error())
		return
	}
	s.audit(r, "server."+req.Action, "settings", "operating system: %s requested", req.Action)
	s.redirect(w, r, back, msg)
}

// handleSSH switches the appliance's SSH server on or off and sets its port.
func (s *Server) handleSSH(w http.ResponseWriter, r *http.Request) {
	const back = "/settings/version#ssh"
	if !helper.IsAppliance("") {
		s.redirectErr(w, r, back, "SSH of this server is managed by its operating system; it can be changed here only on the WatchZit appliance.")
		return
	}
	port, err := strconv.Atoi(strings.TrimSpace(r.FormValue("port")))
	c := helper.SSHConfig{Enabled: r.FormValue("enabled") == "1", Port: port}
	if err == nil {
		err = c.Validate()
	}
	if err != nil {
		s.redirectErr(w, r, back, "Enter an SSH port between 1 and 65535 that WatchZit does not use.")
		return
	}
	if err := s.submit(r, helper.Request{Action: helper.ActionSSH, SSH: &c}); err != nil {
		s.redirectErr(w, r, back, err.Error())
		return
	}
	state := "off"
	if c.Enabled {
		state = "on, port " + strconv.Itoa(c.Port)
	}
	s.audit(r, "settings.ssh", "settings", "SSH of the server: %s", state)
	s.redirect(w, r, back, "The SSH setting is being applied; reload the page in a few seconds.")
}

// uploadTime is how long the upload of a release may take: a package of
// 100 MB at 30 KB/s.
const uploadTime = time.Hour

// handleVersionUpload installs a release uploaded as files (servers without
// internet access): the signed manifest, its signature and the server
// package. The console checks them, the helper checks them again.
func (s *Server) handleVersionUpload(w http.ResponseWriter, r *http.Request) {
	const back = "/settings/version#upload"
	lang := s.lang(r, userFrom(r))
	if !s.helperOK() || s.DataDir == "" {
		s.redirectErr(w, r, back, "This installation has no WatchZit helper (it comes with the Linux packages). Install the new version with install.sh or the package of the release.")
		return
	}
	// the package over a slow line takes longer than the usual request
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(uploadTime))
	_ = rc.SetWriteDeadline(time.Now().Add(uploadTime + 5*time.Minute))
	r.Body = http.MaxBytesReader(w, r.Body, 400<<20)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		s.redirectErr(w, r, back, "Upload manifest.json, manifest.json.sig and the server package of the release.")
		return
	}
	defer func() { _ = r.MultipartForm.RemoveAll() }()
	read := func(name string, max int64) []byte {
		f, _, err := r.FormFile(name)
		if err != nil {
			return nil
		}
		defer f.Close()
		b, _ := io.ReadAll(io.LimitReader(f, max))
		return b
	}
	raw, sig := read("manifest", 1<<20), read("signature", 4096)
	pkg, ph, perr := r.FormFile("package")
	if raw == nil || sig == nil || perr != nil {
		s.redirectErr(w, r, back, "Upload manifest.json, manifest.json.sig and the server package of the release.")
		return
	}
	defer pkg.Close()
	m, err := update.Verify(raw, sig, update.TrustedKeys)
	if err != nil {
		s.redirectErr(w, r, back, translate(lang, "The uploaded release was refused: %s", err.Error()))
		return
	}
	var file *update.File
	for i := range m.Files {
		if f := &m.Files[i]; f.Kind == "server" && f.Name == filepath.Base(ph.Filename) {
			file = f
		}
	}
	if file == nil {
		s.redirectErr(w, r, back, "The package is not the server package of this release (watchzit-server …deb or …rpm).")
		return
	}
	if !update.Newer(m.Version, s.Version) {
		s.redirectErr(w, r, back, translate(lang, "Version %s is not newer than the running one.", m.Version))
		return
	}
	dir := filepath.Join(s.DataDir, "helper", helper.UploadDir)
	_ = os.RemoveAll(dir)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		s.serverError(w, r, err)
		return
	}
	save := func(name string, src io.Reader) error {
		// a plain file name only (the manifest is signed, this is a second fence)
		if name == "" || name != filepath.Base(name) || strings.ContainsAny(name, `/\`) || name == "." || name == ".." {
			return uiErr("The package is not the server package of this release (watchzit-server …deb or …rpm).")
		}
		out, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // #nosec G304 -- names from the verified manifest
		if err != nil {
			return err
		}
		_, err = io.Copy(out, io.LimitReader(src, 1<<30))
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		return err
	}
	err = errors.Join(save("manifest.json", bytes.NewReader(raw)), save("manifest.json.sig", bytes.NewReader(sig)), save(file.Name, pkg))
	if err == nil {
		err = s.submit(r, helper.Request{Action: helper.ActionUpdate, Version: m.Version, Upload: true})
	}
	if err == nil {
		// the new version sends it with agent updates (no internet needed)
		s.keepRelease(m.Version, raw, sig)
	}
	if err != nil {
		_ = os.RemoveAll(dir)
		s.redirectErr(w, r, back, err.Error())
		return
	}
	s.audit(r, "server.update", "settings", "WatchZit %s → %s (uploaded release)", s.Version, m.Version)
	s.redirect(w, r, "/settings/version", "The installation is running; the console restarts when it is done.")
}
