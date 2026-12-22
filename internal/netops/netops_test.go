package netops_test

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/netops"
	"github.com/max-zit/watchzit/internal/netops/netopstest"
)

var quick = netops.Timing{Safety: 1200 * time.Millisecond, Grace: 3 * time.Second, Boot: 3 * time.Second, Update: 3 * time.Second, Notice: 900 * time.Millisecond, Offer: 2 * time.Second,
	Connect: 3 * time.Second, Conn: 10 * time.Second, Command: 4 * time.Second, Retry: 60 * time.Millisecond, Settle: 20 * time.Millisecond, Quiet: 60 * time.Millisecond}

type rec struct {
	mu     sync.Mutex
	safety []string
	log    []string
	from   []netip.Addr
	gw     []netip.Addr
	guard  error
}

func (r *rec) job(vendor, op, port string, s *netopstest.Server) *netops.Job {
	return &netops.Job{ID: 12, Op: op, Vendor: vendor, Address: s.Host, Port: s.Port, User: "writer", Password: []byte("writer-pw"), HostKey: s.HostKey, If: port,
		Guard: func(_ context.Context, seen netops.Seen) error {
			r.from, r.gw = seen.From, seen.Gateways
			return r.guard
		},
		Safety: func(_ context.Context, t string) error {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.safety = append(r.safety, t)
			return nil
		},
		Log: func(f string, a ...any) { r.mu.Lock(); defer r.mu.Unlock(); r.log = append(r.log, f) }, Time: quick}
}

// left is what the job says may still be on the device.
func (r *rec) left() string {
	if len(r.safety) == 0 {
		return ""
	}
	return r.safety[len(r.safety)-1]
}

func want(t *testing.T, o netops.Outcome, status, text string) {
	t.Helper()
	if o.Status != status || !strings.Contains(o.Text, text) {
		t.Fatalf("outcome %+v, want %s with %q", o, status, text)
	}
}

func same(t *testing.T, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("commands:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

const (
	rosVersion = `:put [/system resource get version]`
	rosAll     = `:put [:len [/system scheduler find where name~"^watchzit-op-"]]`
	rosHas     = `:put [:len [/interface ethernet find where name="ether5"]]`
	rosState   = `:put [/interface ethernet get [find where name="ether5"] disabled]`
	rosFrom    = `:foreach i in=[/user active find where via="ssh"] do={:put ([/user active get $i address] . "|" . [/user active get $i name])}`
	rosGW      = `:foreach i in=[/ip route find where dst-address=0.0.0.0/0 active=yes] do={:put [/ip route get $i gateway]}`
	rosAdd     = `:do {/system scheduler add name="watchzit-op-12" interval=10m policy=read,write comment="WatchZit safety net" on-event="/interface ethernet enable [find where name=\"ether5\"]; /system scheduler remove [find where name=\"watchzit-op-12\"]"; :put "wz-ok"} on-error={:put "wz-failed"}`
	rosEntry   = `:put [:len [/system scheduler find where name="watchzit-op-12"]]`
	rosOff     = `:do {/interface ethernet disable [find where name="ether5"]; :put "wz-ok"} on-error={:put "wz-failed"}`
	rosOn      = `:do {/interface ethernet enable [find where name="ether5"]; :put "wz-ok"} on-error={:put "wz-failed"}`
	rosRemove  = `:do {/system scheduler remove [find where name="watchzit-op-12"]; :put "wz-ok"} on-error={:put "wz-failed"}`
	rosUptime  = `:put [/system resource get uptime]`
)

func TestMikroTikPortDisable(t *testing.T) {
	d, r := netopstest.NewRouterOS(t), &rec{}
	o := r.job("mikrotik", netops.PortDisable, "ether5", &d.Server).Run(context.Background())
	want(t, o, netops.Done, "is off")
	same(t, d.Commands(), []string{rosVersion, rosAll, rosHas, rosState, rosFrom, rosGW, rosAdd, rosEntry, rosOff,
		rosState, rosEntry, rosRemove, rosEntry, rosState}) // the second line over a new connection
	if d.Connections() != 2 || !d.Off("ether5") || d.Left() != 0 || r.left() != "" || len(r.safety) != 2 || !strings.Contains(r.safety[0], "watchzit-op-12") {
		t.Fatalf("conns %d, off %v, entries %v, safety %q", d.Connections(), d.Off("ether5"), d.Left(), r.safety)
	}
	if len(r.from) != 1 || r.from[0].String() != "10.0.0.250" {
		t.Fatalf("guard asked about %v", r.from)
	}
}

func TestMikroTikPortEnable(t *testing.T) {
	d, r := netopstest.NewRouterOS(t), &rec{}
	d.With(func() { d.Ports["ether5"] = true })
	want(t, r.job("mikrotik", netops.PortEnable, "ether5", &d.Server).Run(context.Background()), netops.Done, "is on")
	same(t, d.Commands(), []string{rosVersion, rosAll, rosHas, rosState, rosOn, rosState})
	want(t, r.job("mikrotik", netops.PortEnable, "ether5", &d.Server).Run(context.Background()), netops.Done, "already on")
}

// The port that was switched off carried the management after all: the
// device puts it back by itself.
func TestMikroTikRevert(t *testing.T) {
	d, r := netopstest.NewRouterOS(t), &rec{}
	d.With(func() { d.CutPort, d.Fires = "ether5", 500*time.Millisecond })
	want(t, r.job("mikrotik", netops.PortDisable, "ether5", &d.Server).Run(context.Background()), netops.Reverted, "on again")
	d.With(func() {
		if d.Ports["ether5"] || len(d.Entries) != 0 || r.left() != "" {
			t.Fatalf("ports %v, entries %v, left %q", d.Ports, d.Entries, r.left())
		}
	})
}

func TestMikroTikFaults(t *testing.T) {
	run := func(name, status, text string, left bool, set func(*netopstest.RouterOS, *rec, *netops.Job)) {
		t.Run(name, func(t *testing.T) {
			d, r := netopstest.NewRouterOS(t), &rec{}
			j := r.job("mikrotik", netops.PortDisable, "ether5", &d.Server)
			d.With(func() { set(d, r, j) })
			want(t, j.Run(context.Background()), status, text)
			if (r.left() != "") != left {
				t.Fatalf("left on the device: %q", r.left())
			}
			if strings.Contains(text, "Nothing was changed") {
				for _, c := range d.Commands() {
					if strings.Contains(c, "ethernet disable") && !strings.Contains(c, "scheduler add") {
						t.Fatalf("changed the port: %s", c)
					}
				}
			}
		})
	}
	nothing := "Nothing was changed"
	run("guard", "failed", nothing+": no", false, func(_ *netopstest.RouterOS, r *rec, _ *netops.Job) { r.guard = errors.New("no") })
	run("entry refused", "failed", nothing, false, func(d *netopstest.RouterOS, _ *rec, _ *netops.Job) { d.FailAdd = true })
	run("entry ran at once", "failed", nothing, false, func(d *netopstest.RouterOS, _ *rec, _ *netops.Job) { d.Fires = time.Nanosecond })
	run("old entry", "failed", nothing, false, func(d *netopstest.RouterOS, _ *rec, _ *netops.Job) { d.Entries["watchzit-op-3"] = "x" })
	run("no such port", "failed", nothing, false, func(d *netopstest.RouterOS, _ *rec, _ *netops.Job) { delete(d.Ports, "ether5") })
	run("no source address", "failed", nothing, false, func(d *netopstest.RouterOS, _ *rec, _ *netops.Job) { d.From = "" })
	run("not RouterOS", "failed", nothing, false, func(d *netopstest.RouterOS, _ *rec, _ *netops.Job) { d.Version = "bad command name" })
	run("wrong password", "failed", nothing, false, func(_ *netopstest.RouterOS, _ *rec, j *netops.Job) { j.Password = []byte("x") })
	run("other host key", "failed", nothing, false, func(_ *netopstest.RouterOS, _ *rec, j *netops.Job) { j.HostKey = "ssh-ed25519 AAAA" })
	run("no host key", "failed", nothing, false, func(_ *netopstest.RouterOS, _ *rec, j *netops.Job) { j.HostKey = "" })
	run("safety not stored", "failed", nothing, false, func(_ *netopstest.RouterOS, _ *rec, j *netops.Job) {
		j.Safety = func(context.Context, string) error { return errors.New("db") }
	})
	run("no guard", "failed", nothing, false, func(_ *netopstest.RouterOS, _ *rec, j *netops.Job) { j.Guard = nil })
	run("endless output", "failed", nothing+": the device sends too much", false, func(d *netopstest.RouterOS, _ *rec, _ *netops.Job) { d.Endless = rosState })
	run("does not switch off", "failed", "it is on", false, func(d *netopstest.RouterOS, _ *rec, _ *netops.Job) { d.Stuck = true })
	run("entry removed at the third try", "done", "is off", false, func(d *netopstest.RouterOS, _ *rec, _ *netops.Job) { d.KeepEntry = 2 })
	run("entry never removed", "failed", "may still be on the device", true, func(d *netopstest.RouterOS, _ *rec, j *netops.Job) {
		d.KeepEntry = 1 << 20
		j.Time.Grace = 100 * time.Millisecond
	})
	run("device gone", "failed", "may still be on the device", true, func(d *netopstest.RouterOS, _ *rec, j *netops.Job) {
		d.CutPort = "ether5"
		j.Time.Grace = 100 * time.Millisecond
	})
}

func TestMikroTikReboot(t *testing.T) {
	for _, ask := range []bool{false, true} {
		d, r := netopstest.NewRouterOS(t), &rec{}
		d.With(func() { d.AskReboot = ask })
		want(t, r.job("mikrotik", netops.Reboot, "", &d.Server).Run(context.Background()), netops.Done, "restarted")
		same(t, d.Commands()[:4], []string{rosVersion, rosAll, rosUptime, "/system reboot"})
	}
	d, r := netopstest.NewRouterOS(t), &rec{}
	d.With(func() { d.NoReboot = true })
	want(t, r.job("mikrotik", netops.APReboot, "", &d.Server).Run(context.Background()), netops.Failed, "did not restart")
	d.With(func() { d.NoReboot, d.StaysDown = false, true })
	want(t, r.job("mikrotik", netops.Reboot, "", &d.Server).Run(context.Background()), netops.Failed, "could not be reached again")
}

func TestMikroTikFirmware(t *testing.T) {
	d, r := netopstest.NewRouterOS(t), &rec{}
	j := r.job("mikrotik", netops.Firmware, "", &d.Server)
	j.Version = "7.16.2"
	want(t, j.Run(context.Background()), netops.Done, "7.16.2 is installed")
	same(t, d.Commands(), []string{rosVersion, rosAll, `:put [/system resource get free-hdd-space]`,
		`/system package update check-for-updates once`,
		`:put [/system package update get status]`, `:put [/system package update get latest-version]`, rosUptime,
		`/system package update download`, `:put [/system package update get status]`,
		"/system reboot", rosUptime, rosVersion})
	if r.left() != "" || !strings.Contains(r.safety[0], "7.16.2") {
		t.Fatalf("safety %q", r.safety)
	}
	for name, c := range map[string]struct {
		text string
		set  func(*netopstest.RouterOS, *netops.Job)
	}{
		"other version":  {"offers RouterOS 7.16.2, not 7.15", func(_ *netopstest.RouterOS, j *netops.Job) { j.Version = "7.15" }},
		"nothing new":    {"offers no new version", func(d *netopstest.RouterOS, _ *netops.Job) { d.Latest = d.Version }},
		"check failed":   {"offers no new version", func(d *netopstest.RouterOS, _ *netops.Job) { d.Status = "ERROR: could not resolve dns name" }},
		"older":          {"is not newer", func(d *netopstest.RouterOS, _ *netops.Job) { d.Latest = "7.16" }},
		"major version":  {"major version", func(d *netopstest.RouterOS, _ *netops.Job) { d.Version = "6.49.10" }},
		"no space":       {"MiB free", func(d *netopstest.RouterOS, _ *netops.Job) { d.Free = 5 << 20 }},
		"no rights":      {"needs the policy right", func(d *netopstest.RouterOS, _ *netops.Job) { d.NoPolicy = true }},
		"version syntax": {"not a RouterOS version", func(_ *netopstest.RouterOS, j *netops.Job) { j.Version = `7.1"; /system reset` }},
	} {
		d, r := netopstest.NewRouterOS(t), &rec{}
		j := r.job("mikrotik", netops.Firmware, "", &d.Server)
		d.With(func() { c.set(d, j) })
		o := j.Run(context.Background())
		if o.Status != netops.Failed || !strings.Contains(o.Text, "Nothing was changed") || !strings.Contains(o.Text, c.text) || slices.Contains(d.Commands(), "/system reboot") {
			t.Errorf("%s: %+v", name, o)
		}
	}
	d, r = netopstest.NewRouterOS(t), &rec{}
	d.With(func() { d.WrongAfter = "7.16.1" })
	want(t, r.job("mikrotik", netops.Firmware, "", &d.Server).Run(context.Background()), netops.Failed, "runs RouterOS 7.16.1, not 7.16.2")
}

var iosHead = []string{"terminal length 0", "show version", "show reload", "show running-config", "show startup-config"}

const (
	iosPort = "GigabitEthernet0/5"
	iosGW   = "show ip route | include Default gateway|Gateway of last resort"
)

func TestCiscoPortDisable(t *testing.T) {
	for _, modified := range []bool{false, true} {
		d, r := netopstest.NewIOS(t), &rec{}
		d.With(func() { d.Modified, d.Noise = modified, true })
		want(t, r.job("cisco", netops.PortDisable, iosPort, &d.Server).Run(context.Background()), netops.Done, "configuration is saved")
		w := append(slices.Clone(iosHead), "show running-config interface "+iosPort, "show users", iosGW, "show reload", "reload in 10")
		if modified {
			w = append(w, "(save?) no")
		}
		w = append(w, "(confirm)", "show reload", "configure terminal", "interface "+iosPort, "do show reload", "shutdown", "end",
			"terminal length 0", "show version", "show reload", "reload cancel", "show reload", "show running-config interface "+iosPort, "write memory") // over a new connection
		same(t, d.Commands(), w)
		if d.Connections() != 2 || !d.Off(iosPort) || !d.SavedOff(iosPort) || r.left() != "" || !strings.Contains(r.safety[0], "reload in 10") {
			t.Fatalf("conns %d ports %v safety %q", d.Connections(), d.Off(iosPort), r.safety)
		}
	}
}

func TestCiscoPortEnable(t *testing.T) {
	d, r := netopstest.NewIOS(t), &rec{}
	d.With(func() { d.Ports[iosPort], d.Startup[iosPort] = true, true })
	want(t, r.job("cisco", netops.PortEnable, iosPort, &d.Server).Run(context.Background()), netops.Done, "is on and the configuration is saved")
	same(t, d.Commands(), append(slices.Clone(iosHead), "show running-config interface "+iosPort, "configure terminal", "interface "+iosPort, "no shutdown", "end",
		"terminal length 0", "show running-config interface "+iosPort, "write memory"))
}

func TestCiscoRevert(t *testing.T) {
	d, r := netopstest.NewIOS(t), &rec{}
	d.With(func() { d.CutPort, d.Fires = iosPort, 500*time.Millisecond })
	want(t, r.job("cisco", netops.PortDisable, iosPort, &d.Server).Run(context.Background()), netops.Reverted, "saved configuration")
	if r.left() != "" {
		t.Fatalf("left %q", r.left())
	}
}

func TestCiscoFaults(t *testing.T) {
	run := func(name, op, status, text string, left bool, set func(*netopstest.IOS, *rec, *netops.Job)) {
		t.Run(name, func(t *testing.T) {
			d, r := netopstest.NewIOS(t), &rec{}
			j := r.job("cisco", op, iosPort, &d.Server)
			d.With(func() { set(d, r, j) })
			want(t, j.Run(context.Background()), status, text)
			if (r.left() != "") != left {
				t.Fatalf("left on the device: %q", r.left())
			}
			if strings.Contains(text, "Nothing was changed") && slices.Contains(d.Commands(), "configure terminal") {
				t.Fatal("changed the configuration")
			}
		})
	}
	nothing := "Nothing was changed"
	off := netops.PortDisable
	run("guard", off, "failed", nothing+": no", false, func(_ *netopstest.IOS, r *rec, _ *netops.Job) { r.guard = errors.New("no") })
	for _, op := range []string{off, netops.PortEnable, netops.Reboot} {
		run("not saved "+op, op, "failed", nothing+": the running configuration is not saved", false, func(d *netopstest.IOS, _ *rec, _ *netops.Job) { d.Ports["GigabitEthernet0/3"] = true })
	}
	run("privilege", off, "failed", nothing+": the login has no privilege level 15", false, func(d *netopstest.IOS, _ *rec, _ *netops.Job) { d.Privilege = 1 })
	run("unknown question", off, "failed", nothing, false, func(d *netopstest.IOS, _ *rec, _ *netops.Job) { d.ReloadAsk = "Reload the whole stack? [yes/no]: " })
	run("not IOS", off, "failed", nothing, false, func(d *netopstest.IOS, _ *rec, _ *netops.Job) {
		d.IOSName = "Cisco Nexus Operating System (NX-OS) Software"
	})
	run("no source address", off, "failed", nothing, false, func(d *netopstest.IOS, _ *rec, _ *netops.Job) { d.From = "admin-pc.examp" })
	run("no such port", off, "failed", nothing, false, func(d *netopstest.IOS, _ *rec, _ *netops.Job) { delete(d.Ports, iosPort); delete(d.Startup, iosPort) })
	run("no firmware", netops.Firmware, "failed", nothing, false, func(*netopstest.IOS, *rec, *netops.Job) {})
	run("does not switch off", off, "failed", "it is on", false, func(d *netopstest.IOS, _ *rec, _ *netops.Job) { d.Stuck = true })
	run("not saved after", off, "failed", "could not be saved", false, func(d *netopstest.IOS, _ *rec, _ *netops.Job) { d.NoSave = true })
	run("cancelled by somebody else", off, "failed", "it is on", false, func(d *netopstest.IOS, _ *rec, _ *netops.Job) { d.Hijack = true })
	run("scheduled by somebody else", off, "failed", nothing+": a restart is already scheduled", false, func(d *netopstest.IOS, _ *rec, _ *netops.Job) { d.Taken = true })
	run("cancelled at the third try", off, "done", "is off", false, func(d *netopstest.IOS, _ *rec, _ *netops.Job) { d.NoCancel = 2 })
	run("never cancelled", off, "failed", "may still be scheduled", true, func(d *netopstest.IOS, _ *rec, j *netops.Job) {
		d.NoCancel = 1 << 20
		j.Time.Safety, j.Time.Boot = 500*time.Millisecond, 500*time.Millisecond
	})
}

func TestCiscoReboot(t *testing.T) {
	d, r := netopstest.NewIOS(t), &rec{}
	d.With(func() { d.Modified = true })
	want(t, r.job("cisco", netops.Reboot, "", &d.Server).Run(context.Background()), netops.Done, "restarted")
	same(t, d.Commands()[:8], append(slices.Clone(iosHead), "reload", "(save?) no", "(confirm)"))
	d.With(func() { d.ReloadAsk = "Continue? [yes/no]: " })
	want(t, r.job("cisco", netops.Reboot, "", &d.Server).Run(context.Background()), netops.Failed, "did not restart")
}

// A cancelled context (the server stops) ends an action at once and leaves
// the note about the safety entry.
func TestCancel(t *testing.T) {
	d, r := netopstest.NewRouterOS(t), &rec{}
	d.With(func() { d.CutPort = "ether5" })
	ctx, stop := context.WithTimeout(context.Background(), 600*time.Millisecond)
	defer stop()
	start := time.Now()
	r.job("mikrotik", netops.PortDisable, "ether5", &d.Server).Run(ctx)
	if time.Since(start) > 2*time.Second || !strings.Contains(r.left(), "watchzit-op-12") {
		t.Fatalf("%v, left %q", time.Since(start), r.left())
	}
}

func TestValidPort(t *testing.T) {
	for name, ok := range map[string]bool{"ether5": true, "ether2-WAN": true, "sfp-sfpplus1": true, "LAN 3": true, "": false, `ether5"`: false, "ether5;": false, "a$b": false,
		"a[b]": false, "a\nb": false, `a\b`: false, " a": false, "a ": false, "ether5]; /system reset-configuration": false, "é": false, "a{b}": false, strings.Repeat("a", 65): false} {
		if netops.ValidPort("mikrotik", name) != ok {
			t.Errorf("mikrotik %q", name)
		}
	}
	for name, ok := range map[string]bool{"GigabitEthernet0/5": true, "Gi1/0/24": true, "Te1/1/1": true, "Vlan1": false, "Port-channel1": false, "Loopback0": false, "Gi0/5 \nreload": false,
		"Gi0/5\nreload": false, "GigabitEthernet0/5.10": false, "Gi0/1 - 24": false, "range Gi0/1": false, "Gi0/5?": false, "": false, "Gi": false} {
		if netops.ValidPort("cisco", name) != ok {
			t.Errorf("cisco %q", name)
		}
	}
}

// The default gateway the device tells, also when it came over DHCP.
func TestGateways(t *testing.T) {
	for gw, want := range map[string]string{"": "[]", "10.0.0.254": "[10.0.0.254]", "10.0.0.254%bridge1;10.0.0.253": "[10.0.0.254 10.0.0.253]", "pppoe-out1": "[]", "no such item": "[]"} {
		d, r := netopstest.NewRouterOS(t, func(d *netopstest.RouterOS) { d.Gateway = gw }), &rec{}
		r.guard = errors.New("enough")
		r.job("mikrotik", netops.PortDisable, "ether5", &d.Server).Run(context.Background())
		if s := fmt.Sprint(r.gw); s != want {
			t.Errorf("%q: %s", gw, s)
		}
	}
	d, r := netopstest.NewIOS(t, func(d *netopstest.IOS) { d.Gateway = "10.0.0.254" }), &rec{}
	r.guard = errors.New("enough")
	r.job("cisco", netops.PortDisable, iosPort, &d.Server).Run(context.Background())
	if fmt.Sprint(r.gw) != "[10.0.0.254]" {
		t.Errorf("Cisco: %v", r.gw)
	}
}

// Still is asked right before the first change of the other actions.
func TestStill(t *testing.T) {
	no := func(context.Context) error { return errors.New("revoked") }
	for _, op := range []string{netops.PortEnable, netops.Reboot, netops.Firmware} {
		d, r := netopstest.NewRouterOS(t, func(d *netopstest.RouterOS) { d.Ports["ether5"] = true }), &rec{}
		j := r.job("mikrotik", op, "ether5", &d.Server)
		j.Still = no
		want(t, j.Run(context.Background()), netops.Failed, "Nothing was changed: revoked")
		if c := strings.Join(d.Commands(), "\n"); strings.Contains(c, "ethernet enable") || strings.Contains(c, "reboot") || strings.Contains(c, "download") {
			t.Errorf("%s: %s", op, c)
		}
		if op == netops.Firmware {
			continue
		}
		x, r := netopstest.NewIOS(t, func(d *netopstest.IOS) { d.Ports[iosPort], d.Startup[iosPort] = true, true }), &rec{}
		j = r.job("cisco", op, iosPort, &x.Server)
		j.Still = no
		want(t, j.Run(context.Background()), netops.Failed, "Nothing was changed: revoked")
		if slices.Contains(x.Commands(), "reload") || slices.Contains(x.Commands(), "configure terminal") {
			t.Errorf("Cisco %s: %v", op, x.Commands())
		}
	}
}

// A password in an answer is taken out before the answer is cut or its
// spaces are collapsed, also when another secret is a part of it.
func TestAnswersHideSecrets(t *testing.T) {
	const pw = "correct  horse battery"
	d, r := netopstest.NewRouterOS(t, func(d *netopstest.RouterOS) {
		d.Ports["ether5"] = true
		d.Says = strings.Repeat("x", 190) + pw + " and correct horse battery and backup-pw-long"
	}), &rec{}
	d.AddLogin("spaced", pw)
	j := r.job("mikrotik", netops.PortEnable, "ether5", &d.Server)
	j.User, j.Password, j.Hide = "spaced", []byte(pw), []string{"backup-pw", "backup-pw-long"}
	var log strings.Builder
	j.Log = func(f string, a ...any) { fmt.Fprintf(&log, f+"\n", a...) }
	j.Run(context.Background())
	if s := log.String(); !strings.Contains(s, "***") || strings.Contains(s, "correct") || strings.Contains(s, "horse") {
		t.Errorf("log: %s", s)
	}
	if s := netops.Mask("a correct horse battery, backup-pw-long, backup-pw", "backup-pw", "backup-pw-long", pw, ""); s != "a ***, ***, ***" {
		t.Errorf("mask: %s", s)
	}
}
