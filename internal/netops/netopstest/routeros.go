package netopstest

import (
	"bufio"
	"fmt"
	"io"
	"regexp"
	"strings"
	"testing"
	"time"
)

// RouterOS is a fake MikroTik router. Its server reads the fields from the
// start on: set them in NewRouterOS, afterwards use (and read) them only
// inside With.
type RouterOS struct {
	Server
	Ports      map[string]bool // Ethernet port → disabled
	Entries    map[string]string
	Version    string
	Latest     string // what the update server offers
	Status     string // after the check for updates ("" = worked out)
	Free       int64
	Boot       time.Time
	Gateway    string // of the active default route (also from DHCP)
	Endless    string // this command prints without an end
	Says       string // the answer of :do commands instead of wz-ok
	From       string // where the device sees the logins come from
	Config     string // what /export prints
	AskReboot  bool   // asks "Reboot, yes? [y/N]:"
	CutPort    string // switching this port off cuts WatchZit off
	Fires      time.Duration
	FailAdd    bool // scheduler entries are not accepted
	KeepEntry  int  // this many removals of an entry fail
	Stuck      bool // a port does not switch off
	NoReboot   bool
	StaysDown  bool
	WrongAfter string // runs this version after an update

	Answers    map[string]string // these commands only print this
	NoPolicy   bool              // the login has no policy right (RouterOS group write)
	downloaded bool
	downUntil  time.Time
}

// NewRouterOS starts one with the ports ether1 to ether5; set changes it
// before that.
func NewRouterOS(t testing.TB, set ...func(*RouterOS)) *RouterOS {
	r := &RouterOS{Ports: map[string]bool{"ether1": false, "ether2": false, "ether3": false, "ether4": false, "ether5": false}, Entries: map[string]string{},
		Version: "7.16.1", Latest: "7.16.2", Free: 100 << 20, Boot: time.Now().Add(-100 * time.Hour), From: "10.0.0.250", Fires: time.Hour,
		Config: "# software id = X\n/interface bridge add name=bridge1\n/ip address add address=10.0.0.1/24 interface=bridge1\n/ip route add gateway=10.0.0.254\n"}
	for _, f := range set {
		f(r)
	}
	r.start(t, r)
	return r
}

// Off tells whether a port is switched off.
func (r *RouterOS) Off(port string) bool { r.mu.Lock(); defer r.mu.Unlock(); return r.Ports[port] }

// Left counts the scheduler entries.
func (r *RouterOS) Left() int { r.mu.Lock(); defer r.mu.Unlock(); return len(r.Entries) }

// Exported is its configuration.
func (r *RouterOS) Exported() string { r.mu.Lock(); defer r.mu.Unlock(); return r.Config }

// With changes the device under its lock.
func (r *RouterOS) With(f func()) { r.mu.Lock(); defer r.mu.Unlock(); f() }

func (r *RouterOS) reachable() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return !(r.CutPort != "" && r.Ports[r.CutPort]) && time.Now().After(r.downUntil)
}

func (r *RouterOS) shell(string, io.ReadWriter) {}

var (
	rosDo      = regexp.MustCompile(`^:do \{(.*); :put "wz-ok"\} on-error=\{:put "wz-failed"\}$`)
	rosPortGet = regexp.MustCompile(`^:put \[/interface ethernet get \[find where name="([^"\\$\]]+)"\] disabled\]$`)
	rosPortLen = regexp.MustCompile(`^:put \[:len \[/interface ethernet find where name="([^"\\$\]]+)"\]\]$`)
	rosPortSet = regexp.MustCompile(`^/interface ethernet (enable|disable) \[find where name="([^"\\$\]]+)"\]$`)
	rosEntry   = regexp.MustCompile(`^:put \[:len \[/system scheduler find where name="([a-z0-9-]+)"\]\]$`)
	rosAdd     = regexp.MustCompile(`^/system scheduler add name="(watchzit-op-\d+)" interval=10m policy=read,write comment="WatchZit safety net" on-event="(.*)"$`)
	rosRemove  = regexp.MustCompile(`^/system scheduler remove \[find where name="([a-z0-9-]+)"\]$`)
)

func (r *RouterOS) exec(user, cmd string, ch io.ReadWriter) {
	put := func(f string, a ...any) { _, _ = fmt.Fprintf(ch, f+"\r\n", a...) }
	if cmd == "/export terse show-sensitive" {
		r.mu.Lock()
		c := r.Config
		r.mu.Unlock()
		_, _ = io.WriteString(ch, c)
		return
	}
	r.note(cmd)
	r.mu.Lock()
	said, fixed := r.Answers[cmd]
	r.mu.Unlock()
	if fixed {
		put("%s", said)
		return
	}
	if cmd == "/system reboot" {
		r.reboot(ch)
		return
	}
	r.mu.Lock()
	endless := r.Endless == cmd
	r.mu.Unlock()
	if endless {
		for {
			if _, err := io.WriteString(ch, strings.Repeat("ether5 ", 2000)); err != nil {
				return
			}
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if sub, ok := strings.CutPrefix(cmd, "/system package update "); ok {
		if r.NoPolicy {
			put("not enough permissions (9) (/system/package/update/%s; line 1)", sub)
		} else if r.change(cmd) {
			put("            channel: stable\r\n  installed-version: %s\r\n             status: finding out latest version...\r\n", r.Version)
		}
		return
	}
	if m := rosDo.FindStringSubmatch(cmd); m != nil {
		if r.Says != "" {
			put("%s", r.Says)
		} else if r.change(m[1]) {
			put("wz-ok")
		} else {
			put("wz-failed")
		}
		return
	}
	switch cmd {
	case `:put [/system resource get version]`:
		put("%s (stable)", r.Version)
		return
	case `:put [/system resource get uptime]`:
		d := time.Since(r.Boot)
		put("%dw%dd%02d:%02d:%02d", int(d.Hours())/168, int(d.Hours())/24%7, int(d.Hours())%24, int(d.Minutes())%60, int(d.Seconds())%60)
		return
	case `:put [/system resource get free-hdd-space]`:
		put("%d", r.Free)
		return
	case `:put [/system package update get status]`:
		switch {
		case r.Status != "":
			put("%s", r.Status)
		case r.downloaded:
			put("Downloaded, please reboot router to upgrade it")
		case r.Latest == r.Version:
			put("System is already up to date")
		default:
			put("New version is available")
		}
		return
	case `:put [/system package update get latest-version]`:
		put("%s", r.Latest)
		return
	case `:put [:len [/system scheduler find where name~"^watchzit-op-"]]`:
		put("%d", len(r.Entries))
		return
	case `:foreach i in=[/user active find where via="ssh"] do={:put ([/user active get $i address] . "|" . [/user active get $i name])}`:
		put("192.0.2.77|somebody")
		put("%s|%s", r.From, user)
		return
	}
	if cmd == `:foreach i in=[/ip route find where dst-address=0.0.0.0/0 active=yes] do={:put [/ip route get $i gateway]}` {
		put("%s", r.Gateway)
		return
	}
	if m := rosPortGet.FindStringSubmatch(cmd); m != nil {
		if off, ok := r.Ports[m[1]]; ok {
			put("%v", off)
		} else {
			put("no such item")
		}
		return
	}
	if m := rosPortLen.FindStringSubmatch(cmd); m != nil {
		_, ok := r.Ports[m[1]]
		put("%d", map[bool]int{true: 1}[ok])
		return
	}
	if m := rosEntry.FindStringSubmatch(cmd); m != nil {
		_, ok := r.Entries[m[1]]
		put("%d", map[bool]int{true: 1}[ok])
		return
	}
	put("bad command name (line 1 column 1)")
}

// change runs what is inside a :do block or an on-event; r.mu is held.
func (r *RouterOS) change(cmd string) bool {
	if m := rosPortSet.FindStringSubmatch(cmd); m != nil {
		if _, ok := r.Ports[m[2]]; !ok {
			return false
		}
		if !r.Stuck {
			r.Ports[m[2]] = m[1] == "disable"
		}
		if r.CutPort != "" && r.Ports[r.CutPort] {
			go r.hangUp()
		}
		return true
	}
	if m := rosAdd.FindStringSubmatch(cmd); m != nil {
		if r.FailAdd {
			return false
		}
		event := strings.ReplaceAll(m[2], `\"`, `"`)
		r.Entries[m[1]] = event
		time.AfterFunc(r.Fires, func() {
			r.mu.Lock()
			defer r.mu.Unlock()
			if _, ok := r.Entries[m[1]]; ok {
				for _, c := range strings.Split(event, "; ") {
					r.change(c)
				}
			}
		})
		return true
	}
	if m := rosRemove.FindStringSubmatch(cmd); m != nil {
		if r.KeepEntry > 0 {
			r.KeepEntry--
			return false
		}
		delete(r.Entries, m[1])
		return true
	}
	switch cmd {
	case `/system package update check-for-updates once`:
		return true
	case `/system package update download`:
		r.downloaded = true
		return true
	}
	return false
}

func (r *RouterOS) reboot(ch io.ReadWriter) {
	r.mu.Lock()
	ask := r.AskReboot
	r.mu.Unlock()
	if ask {
		_, _ = io.WriteString(ch, "Reboot, yes? [y/N]: \r\n")
		if l, _ := bufio.NewReader(ch).ReadString('\n'); strings.TrimSpace(l) != "y" {
			return
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.NoReboot {
		return
	}
	r.Boot, r.downUntil = time.Now(), time.Now().Add(100*time.Millisecond)
	if r.StaysDown {
		r.downUntil = time.Now().Add(time.Hour)
	}
	if r.downloaded {
		r.Version, r.downloaded = r.Latest, false
		if r.WrongAfter != "" {
			r.Version = r.WrongAfter
		}
	}
	go r.hangUp()
}
