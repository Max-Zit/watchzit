// Package netops makes a few fixed changes on network devices over SSH:
// switch a port off or on, restart the device, update RouterOS. MikroTik
// RouterOS and Cisco IOS only. No text of a request ever becomes a
// command: the port name must match a strict pattern and is quoted, and
// everything else is fixed here.
//
// The caller checks who may do what, that the port may be switched off, and
// makes a configuration backup first (internal/web/api_ops.go).
package netops

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/max-zit/watchzit/internal/cfgbackup"
)

// The actions.
const (
	Backup      = "config.backup_now"
	PortDisable = "port.disable"
	PortEnable  = "port.enable"
	Reboot      = "device.reboot"
	APReboot    = "ap.reboot"
	Firmware    = "firmware.update"
)

// Ops lists the actions.
var Ops = []string{Backup, PortDisable, PortEnable, Reboot, APReboot, Firmware}

// Vendors with network actions (the methods of the configuration backup).
const (
	MikroTik = cfgbackup.MikroTik
	Cisco    = cfgbackup.Cisco
)

// Supports tells whether an action exists for a vendor.
func Supports(vendor, op string) bool {
	switch vendor {
	case MikroTik:
		return slices.Contains(Ops, op)
	case Cisco:
		return slices.Contains(Ops, op) && op != Firmware
	}
	return false
}

// SafetyMinutes is when the safety net on the device puts a port back.
const SafetyMinutes = 10

// Timing are the pauses and limits (tests shorten them).
type Timing struct {
	Safety  time.Duration // SafetyMinutes as the console waits for it
	Grace   time.Duration // after the safety net ran: until the device answers again (MikroTik)
	Boot    time.Duration // a restart
	Update  time.Duration // a restart that installs RouterOS
	Notice  time.Duration // the device must have gone down this long after the restart command
	Offer   time.Duration // the check for a new RouterOS, and its download
	Connect time.Duration // one attempt to connect and sign in
	Conn    time.Duration // one SSH connection
	Command time.Duration // one command in the Cisco shell
	Retry   time.Duration // between connection attempts
	Settle  time.Duration // after the safety entry was added
	Quiet   time.Duration // no more output: the prompt is complete
}

// DefaultTiming is used by the server.
var DefaultTiming = Timing{Safety: SafetyMinutes * time.Minute, Grace: 3 * time.Minute, Boot: 20 * time.Minute, Update: 25 * time.Minute, Notice: 4 * time.Minute,
	Offer: 10 * time.Minute, Connect: 30 * time.Second, Conn: 3 * time.Minute, Command: 75 * time.Second, Retry: 15 * time.Second, Settle: 2 * time.Second, Quiet: 400 * time.Millisecond}

// MaxTime limits a whole action: every wait above fits.
const MaxTime = 60 * time.Minute

// How an action ended.
const (
	Done     = "done"
	Failed   = "failed"
	Reverted = "reverted"
)

// Outcome is the end of an action with a sentence for people.
type Outcome struct {
	Status string
	Text   string
}

// Seen is what the device itself tells about its connections.
type Seen struct {
	From     []netip.Addr // where it sees this login come from
	Gateways []netip.Addr // its default gateways now, also those from DHCP (none: not known)
}

// Job is one action on one device.
type Job struct {
	ID       int64  // names the safety entry on the device
	Op       string // not Backup: the caller does that
	Vendor   string
	Address  string
	Port     int
	User     string
	Password []byte // the caller clears it afterwards
	HostKey  string // must be known already
	If       string // the port of port.disable and port.enable
	Version  string // firmware.update: the only version wanted ("" = the one offered)
	// Guard is asked right before a port is switched off.
	Guard func(ctx context.Context, seen Seen) error
	// Still is asked right before every other first change: may the action
	// still be done (the token was not revoked meanwhile …)? nil: yes.
	Still func(ctx context.Context) error
	// Hide are more texts that must not appear in a message (Password never
	// does).
	Hide []string
	// Safety stores what may be left on the device before it is put there,
	// and "" when it is certainly gone. After an error nothing is changed.
	Safety func(ctx context.Context, text string) error
	Log    func(format string, args ...any)
	Time   Timing

	boot time.Time // when the device started, as measured before a restart
}

var (
	mikrotikPort = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9 ._+/-]{0,62}[A-Za-z0-9._+/-])?$`)
	ciscoPort    = regexp.MustCompile(`^(Ethernet|FastEthernet|GigabitEthernet|TwoGigabitEthernet|FiveGigabitEthernet|TenGigabitEthernet|TwentyFiveGigE|FortyGigabitEthernet|HundredGigE|Et|Fa|Gi|Tw|Fi|Te|Twe|Fo|Hu)[0-9]{1,3}(/[0-9]{1,3}){0,3}$`)
	versionText  = regexp.MustCompile(`^[0-9]{1,2}\.[0-9]{1,3}(\.[0-9]{1,3})?((beta|rc|alpha)[0-9]{1,3})?$`)
)

// ValidPort checks a port name against the vendor's strict pattern.
func ValidPort(vendor, name string) bool {
	switch vendor {
	case MikroTik:
		return mikrotikPort.MatchString(name)
	case Cisco:
		return ciscoPort.MatchString(name)
	}
	return false
}

// ValidVersion checks a RouterOS version.
func ValidVersion(v string) bool { return versionText.MatchString(v) }

// Run does the action. A cancelled ctx ends it at once: the state of the
// device is then unknown and the caller reports what Safety stored last.
func (j *Job) Run(ctx context.Context) Outcome {
	port := j.Op == PortDisable || j.Op == PortEnable
	switch {
	case !Supports(j.Vendor, j.Op) || j.Op == Backup:
		return unchanged("this action does not exist for this device")
	case j.HostKey == "":
		return unchanged("the SSH host key of the device is not known yet")
	case port && !ValidPort(j.Vendor, j.If):
		return unchanged("the port name has characters that are not allowed")
	case j.Op == PortDisable && j.Guard == nil:
		return unchanged("the port was not checked")
	case j.Version != "" && !ValidVersion(j.Version):
		return unchanged("the version is not a RouterOS version")
	case j.ID <= 0 || j.User == "" || len(j.Password) == 0:
		return unchanged("no login")
	}
	if j.Vendor == Cisco {
		return j.runCisco(ctx)
	}
	return j.runMikroTik(ctx)
}

func unchanged(format string, args ...any) Outcome {
	return Outcome{Failed, "Nothing was changed: " + fmt.Sprintf(format, args...) + "."}
}

func failed(format string, args ...any) Outcome { return Outcome{Failed, fmt.Sprintf(format, args...)} }

// dial opens a new connection; the device must show the pinned host key.
func (j *Job) dial(ctx context.Context, limit time.Duration) (*ssh.Client, func(), error) {
	if j.HostKey == "" {
		return nil, nil, errors.New("the SSH host key of the device is not known yet")
	}
	cctx, cancel := context.WithTimeout(ctx, limit)
	type answer struct {
		c   *ssh.Client
		err error
	}
	ch := make(chan answer, 1)
	go func() {
		c, _, err := cfgbackup.Dial(cctx, cfgbackup.Target{Address: j.Address, Port: j.Port, User: j.User, Password: string(j.Password), HostKey: j.HostKey})
		ch <- answer{c, err}
	}()
	late := time.NewTimer(j.Time.Connect)
	defer late.Stop()
	drop := func() {
		cancel()
		if a := <-ch; a.c != nil {
			_ = a.c.Close()
		}
	}
	select {
	case <-ctx.Done():
		go drop()
		return nil, nil, ctx.Err()
	case <-late.C:
		go drop()
		return nil, nil, errors.New("the device does not answer on SSH in time")
	case a := <-ch:
		if a.err != nil {
			cancel()
			return nil, nil, a.err
		}
		stop := context.AfterFunc(cctx, func() { _ = a.c.Close() })
		return a.c, func() { stop(); _ = a.c.Close(); cancel() }, nil
	}
}

// pause waits; false: ctx ended.
func pause(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// refused: trying again cannot help, the device answered but will not let
// this login in.
func refused(err error) bool {
	return errors.Is(err, cfgbackup.ErrHostKey) || errors.Is(err, cfgbackup.ErrAuth)
}

// cleared notes that nothing of the safety net is left on the device.
func (j *Job) cleared(ctx context.Context) {
	if err := j.Safety(ctx, ""); err != nil {
		j.Log("could not store that the safety entry is gone: %v", err)
	}
}

// Mask replaces the secrets in a text, the longest first, also written with
// single spaces or with spaces for tabs and line ends.
func Mask(text string, secrets ...string) string {
	var all []string
	for _, x := range secrets {
		all = append(all, x, strings.Join(strings.Fields(x), " "))
	}
	slices.SortFunc(all, func(a, b string) int { return len(b) - len(a) })
	for _, x := range slices.Compact(all) {
		if x != "" {
			text = strings.ReplaceAll(text, x, "***")
		}
	}
	return text
}

// still asks Still.
func (j *Job) still(ctx context.Context) error {
	if j.Still == nil {
		return nil
	}
	return j.Still(ctx)
}

// short makes one line of device output for a message. Secrets go before
// anything is cut: a part of one could not be found any more.
func (j *Job) short(s string) string {
	hide := append([]string{string(j.Password)}, j.Hide...)
	s = Mask(strings.Join(strings.Fields(Mask(s, hide...)), " "), hide...)
	if r := []rune(s); len(r) > 200 {
		s = string(r[:200]) + " …"
	}
	if s == "" {
		return "(no answer)"
	}
	return s
}

func at(t time.Time) string { return t.UTC().Format("15:04 UTC") }
