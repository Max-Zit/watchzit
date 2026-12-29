// Package helper is the root side of the console: the console runs as the
// unprivileged watchzit user and asks for the few things that need root
// (installing a new version, the time zone, the appliance's network) by
// writing request.json into <data-dir>/helper. A systemd path unit then
// starts "watchzit-server --helper", which does the work and writes
// result.json.
//
// The helper trusts nothing in the request beyond the wish itself: a new
// version must be a release signed with a WatchZit release key (checked
// again here, on files only root can write) and newer than the installed
// one; time zones and network settings are validated.
package helper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Actions.
const (
	ActionUpdate    = "update"
	ActionTimeZone  = "timezone"
	ActionNetwork   = "network"
	ActionRestart   = "restart"
	ActionSSH       = "ssh"        // Request.SSH (appliance)
	ActionOSStatus  = "os-status"  // refresh os-status.json
	ActionOSAuto    = "os-auto"    // automatic security updates on/off (Enable)
	ActionOSUpgrade = "os-upgrade" // install all operating system updates
	ActionReboot    = "reboot"     // restart the server
)

// Request is what the console asks for.
type Request struct {
	Action      string         `json:"action"`
	Version     string         `json:"version,omitempty"`
	Channel     string         `json:"channel,omitempty"` // update: "" official, "testing" release candidates
	TimeZone    string         `json:"timezone,omitempty"`
	Network     *NetworkConfig `json:"network,omitempty"`
	SSH         *SSHConfig     `json:"ssh,omitempty"`
	Enable      bool           `json:"enable,omitempty"` // ActionOSAuto
	Upload      bool           `json:"upload,omitempty"` // ActionUpdate from files in UploadDir
	RequestedBy string         `json:"requested_by"`
	At          time.Time      `json:"at"`
}

// Result is what the helper did.
type Result struct {
	Action   string    `json:"action"`
	Status   string    `json:"status"` // running, done, failed, rolled-back
	Message  string    `json:"message"`
	Version  string    `json:"version,omitempty"`
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished,omitempty"`
	restart  bool      // restart the console after writing the result
}

// Files in <data-dir>/helper.
const (
	RequestFile = "request.json"
	ResultFile  = "result.json"
	// ServerFile is written by the console at start: where it listens, so
	// the helper can check that it came back after an update.
	ServerFile = "server.json"
	// UploadDir holds a release uploaded in the console.
	UploadDir = "upload"
	// FailedFile names the version whose installation was rolled back: the
	// console does not install it by itself again.
	FailedFile = "update-failed.json"
)

// ServerInfo is ServerFile.
type ServerInfo struct {
	Version    string `json:"version"`
	MgmtListen string `json:"mgmt_listen"`
	// State is StateStarting while the console opens (and migrates) its
	// database, "" when it answers; Started is when this process started.
	State   string    `json:"state,omitempty"`
	Started time.Time `json:"started,omitzero"`
}

// StateStarting: see ServerInfo.
const StateStarting = "starting"

// FailedUpdate is FailedFile.
type FailedUpdate struct {
	Version string    `json:"version"`
	Message string    `json:"message"`
	At      time.Time `json:"at"`
}

// HealthURL is where this server asks its own console: on loopback, or on
// the one address the console listens on.
func (i ServerInfo) HealthURL() (string, error) {
	host, port, err := net.SplitHostPort(i.MgmtListen)
	if err != nil {
		return "", err
	}
	if a, err := netip.ParseAddr(host); err != nil || a.IsUnspecified() {
		host = "127.0.0.1"
	}
	return "https://" + net.JoinHostPort(host, port) + "/login", nil
}

// Helper does the work. The fields let tests use a temporary root and a
// fake command runner.
type Helper struct {
	DataDir  string // /var/lib/watchzit
	CacheDir string // /var/cache/watchzit (root only)
	Root     string // "" in production
	EnvFile  string // /etc/watchzit/server.env
	Binary   string // /usr/bin/watchzit-server
	Source   string // release location (default update.DefaultSource)
	Log      func(format string, args ...any)
	Run      func(ctx context.Context, name string, args ...string) ([]byte, error)
	// Healthy checks that the console answers (tests replace it).
	Healthy func(ctx context.Context) error
	// Dump and Restore back up and restore the database (tests replace them).
	Dump, Restore func(ctx context.Context, dbURL, path string) error
	// Free is the free space of the file system of a folder (tests replace it).
	Free func(dir string) (uint64, error)
	// DBSize is the size of the database (tests replace it).
	DBSize func(ctx context.Context, dbURL string) (uint64, error)
}

// RunCommand runs a program (the real Run).
func RunCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- fixed programs with validated arguments
	cmd.WaitDelay = 10 * time.Second               // a child it leaves behind when ctx ends is not waited for
	out, err := cmd.CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("%s: %v: %s", name, err, strings.TrimSpace(lastLines(string(out), 5)))
	}
	return out, nil
}

func lastLines(s string, n int) string {
	l := strings.Split(strings.TrimSpace(s), "\n")
	if len(l) > n {
		l = l[len(l)-n:]
	}
	return strings.Join(l, " | ")
}

func (h *Helper) path(p string) string { return filepath.Join(h.Root, p) }

// folder opens the console's helper folder. The console user owns it and
// everything around it: opened this way, neither a link in place of the
// folder nor one in it leads out of the console's data directory.
func (h *Helper) folder() (*os.Root, error) {
	data, err := os.OpenRoot(h.DataDir)
	if err != nil {
		return nil, err
	}
	defer data.Close()
	return data.OpenRoot("helper")
}

func (h *Helper) logf(format string, args ...any) {
	if h.Log != nil {
		h.Log(format, args...)
	}
}

// LockFile keeps two helper runs (the path unit and the appliance's setup
// menu) from handling the same request; /run is writable by root only.
const LockFile = "/run/watchzit-helper.lock"

// maxRequest is the largest request (or server.json) the helper reads.
const maxRequest = 64 << 10

// actionLimit ends everything but an update (operating system updates take
// the longest).
const actionLimit = 2 * time.Hour

// Handle processes a pending request, if any.
func (h *Helper) Handle(ctx context.Context) error {
	lp := h.path(LockFile)
	if err := os.MkdirAll(filepath.Dir(lp), 0o755); err != nil { // #nosec G301 -- /run
		return err
	}
	unlock, err := lockFile(lp)
	if err != nil {
		return fmt.Errorf("helper lock: %w", err)
	}
	defer unlock()
	dir, err := h.folder()
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer dir.Close()
	b, err := h.readOwn(dir, RequestFile, maxRequest)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	// Remove it first: a request is handled once, even if it fails (Remove
	// takes away a link, never its target).
	_ = dir.Remove(RequestFile)
	if err != nil {
		// a refused request (a link, a FIFO, too big) is answered, not an
		// error of the helper: failed runs would make systemd stop starting
		// it (start limit) and block the next real request
		h.logf("request refused: %v", err)
		return h.finish(Result{Action: "unknown", Status: "failed", Message: "request refused: " + err.Error(), Started: time.Now().UTC()})
	}
	var req Request
	if err := json.Unmarshal(b, &req); err != nil {
		return h.finish(Result{Action: "unknown", Status: "failed", Message: "unreadable request", Started: time.Now().UTC()})
	}
	res := Result{Action: req.Action, Status: "running", Started: time.Now().UTC(), Version: req.Version}
	_ = h.write(res)
	h.logf("%s requested by %s", req.Action, req.RequestedBy)
	// An update has its own limits for every step; its rollback has to come
	// to an end whatever happens.
	if req.Action != ActionUpdate {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, actionLimit)
		defer cancel()
	}
	switch req.Action {
	case ActionUpdate:
		res = h.update(ctx, req, res)
	case ActionTimeZone:
		res = h.timeZone(ctx, req, res)
	case ActionNetwork:
		res = h.network(ctx, req, res)
	case ActionRestart:
		res.Status, res.Message, res.restart = "done", "the console restarts", true
	case ActionSSH:
		res = h.ssh(ctx, req, res)
	case ActionOSStatus, ActionOSAuto, ActionOSUpgrade:
		res = h.osAction(ctx, req, res)
	case ActionReboot:
		res.Status, res.Message = "done", "the server restarts"
	default:
		res.Status, res.Message = "failed", "unknown action"
	}
	err = h.finish(res)
	// The console reads the time zone and its ports when it starts.
	if res.restart {
		_, _ = h.Run(ctx, "systemctl", "restart", "watchzit-server")
	}
	if req.Action == ActionReboot && res.Status == "done" {
		_, _ = h.Run(ctx, "systemctl", "reboot")
	}
	return err
}

// openOwn opens a file the console left for the helper without trusting
// its folder: the console user owns it and could put a link, a FIFO or
// another user's file there. Only a regular file of the console user (or
// root) is opened, of at most max bytes; what counts is the file that was
// opened, not what had its name before.
func (h *Helper) openOwn(dir *os.Root, name string, max int64) (*os.File, error) {
	fi, err := dir.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() { // not even opened: a device could react to it
		return nil, fmt.Errorf("%s is not a regular file", name)
	}
	f, err := dir.OpenFile(name, os.O_RDONLY|nonBlock, 0)
	if err != nil {
		return nil, err
	}
	if err := h.checkOwn(f, name, max); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func (h *Helper) checkOwn(f *os.File, name string, max int64) error {
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	ref, err := os.Stat(h.DataDir)
	if err != nil {
		return err
	}
	switch {
	case !fi.Mode().IsRegular():
		return fmt.Errorf("%s is not a regular file", name)
	case !ownedBy(fi, ref):
		return fmt.Errorf("%s belongs to another user", name)
	case fi.Size() > max:
		return fmt.Errorf("%s is too large", name)
	}
	return nil
}

// readOwn reads such a file; it may grow meanwhile.
func (h *Helper) readOwn(dir *os.Root, name string, max int64) ([]byte, error) {
	f, err := h.openOwn(dir, name, max)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err == nil && int64(len(b)) > max {
		return nil, fmt.Errorf("%s is too large", name)
	}
	return b, err
}

func (h *Helper) finish(res Result) error {
	res.Finished = time.Now().UTC()
	h.logf("%s: %s %s", res.Action, res.Status, res.Message)
	return h.write(res)
}

// write publishes the result for the console (world-readable, root-owned:
// the console reads it but cannot fake it for the next run).
func (h *Helper) write(res Result) error {
	b, _ := json.MarshalIndent(res, "", "  ")
	return h.writeFile(ResultFile, b)
}

// writeFile replaces a file of the helper directory (see write).
func (h *Helper) writeFile(name string, b []byte) error {
	dir, err := h.folder()
	if err != nil {
		return err
	}
	defer dir.Close()
	// The directory belongs to the console user: never follow a link it
	// may have planted (O_EXCL also refuses an existing link), and replace
	// result.json by a rename, which replaces a link, not its target.
	tmp := fmt.Sprintf("%s.%d.tmp", name, time.Now().UnixNano())
	f, err := dir.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644) // read by the console
	if err != nil {
		return err
	}
	_, werr := f.Write(b)
	if err := f.Close(); werr == nil {
		werr = err
	}
	if werr != nil {
		_ = dir.Remove(tmp)
		return werr
	}
	return dir.Rename(tmp, name)
}

// ReadResult reads the last result (for the console).
func ReadResult(dataDir string) (*Result, error) {
	b, err := os.ReadFile(filepath.Join(dataDir, "helper", ResultFile)) // #nosec G304 -- our data directory
	if err != nil {
		return nil, err
	}
	var r Result
	return &r, json.Unmarshal(b, &r)
}

// ReadFailedUpdate reads which version was rolled back (for the console).
func ReadFailedUpdate(dataDir string) (*FailedUpdate, error) {
	b, err := os.ReadFile(filepath.Join(dataDir, "helper", FailedFile)) // #nosec G304 -- our data directory
	if err != nil {
		return nil, err
	}
	var f FailedUpdate
	return &f, json.Unmarshal(b, &f)
}

// Pending reports whether a request waits for the helper.
func Pending(dataDir string) bool {
	_, err := os.Stat(filepath.Join(dataDir, "helper", RequestFile))
	return err == nil
}

// longestRun is when an update that is still "running" is given up: the
// helper's service is stopped after it (TimeoutStartSec). Everything else
// ends by actionLimit.
const longestRun = 16 * time.Hour

// Running is the request the helper works on now, nil when there is none.
// One from before the computer started is over: nobody finished it.
func Running(dataDir string) *Result {
	r, err := ReadResult(dataDir)
	limit := actionLimit + 15*time.Minute
	if err == nil && r.Action == ActionUpdate {
		limit = longestRun
	}
	if err != nil || r.Status != "running" || time.Since(r.Started) > limit || r.Started.Before(bootTime()) {
		return nil
	}
	return r
}

// bootTime is when this computer started (zero when not known).
var bootTime = func() time.Time {
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return time.Time{}
	}
	f := strings.Fields(string(b))
	if len(f) == 0 {
		return time.Time{}
	}
	secs, err := strconv.ParseFloat(f[0], 64)
	if err != nil {
		return time.Time{}
	}
	return time.Now().Add(-time.Duration(secs * float64(time.Second)))
}

// Submit writes a request for the helper (the console side).
func Submit(dataDir string, req Request) error {
	d := filepath.Join(dataDir, "helper")
	if err := os.MkdirAll(d, 0o750); err != nil {
		return err
	}
	req.At = time.Now().UTC()
	b, _ := json.Marshal(req)
	tmp := filepath.Join(d, RequestFile+".tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(d, RequestFile))
}

// Available reports whether this installation has the root helper (the
// Linux packages install its systemd units).
func Available() bool {
	for _, p := range []string{"/usr/lib/systemd/system/watchzit-helper.path", "/lib/systemd/system/watchzit-helper.path", "/etc/systemd/system/watchzit-helper.path"} {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}

// WriteServerInfo is called by the console at start: with StateStarting
// before it opens its database (the address stays the one known before),
// and without it when it listens.
func WriteServerInfo(dataDir string, info ServerInfo) error {
	d := filepath.Join(dataDir, "helper")
	if err := os.MkdirAll(d, 0o750); err != nil {
		return err
	}
	p := filepath.Join(d, ServerFile)
	if info.MgmtListen == "" {
		var old ServerInfo
		if b, err := os.ReadFile(p); err == nil && json.Unmarshal(b, &old) == nil { // #nosec G304 -- our data directory
			info.MgmtListen = old.MgmtListen
		}
	}
	b, _ := json.Marshal(info)
	if err := os.WriteFile(p+".tmp", b, 0o600); err != nil {
		return err
	}
	return os.Rename(p+".tmp", p)
}
