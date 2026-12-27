package netops_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/netops"
	"github.com/max-zit/watchzit/internal/netops/netopstest"
)

// Answers that are not what WatchZit asked for: an action must stop before
// its first change, or say what it could not make sure of.

func TestMikroTikAnswers(t *testing.T) {
	const (
		check    = `/system package update check-for-updates once`
		download = `/system package update download`
		status   = `:put [/system package update get status]`
		nothing  = "Nothing was changed"
	)
	for _, c := range []struct {
		name, op, cmd, answer string
		status, text          string
		never                 string // a command that must not have been sent
	}{
		{"scheduler entries not counted", netops.PortDisable, rosAll, "no such item", netops.Failed, nothing, "scheduler add"},
		{"a count below zero", netops.PortDisable, rosAll, "-1", netops.Failed, nothing, "scheduler add"},
		{"no such port", netops.PortDisable, rosHas, "0", netops.Failed, nothing + ": the device has no Ethernet port ether5", "scheduler add"},
		{"two ports of this name", netops.PortDisable, rosHas, "2", netops.Failed, nothing + ": the device has no Ethernet port ether5", "scheduler add"},
		{"own login not listed", netops.PortDisable, rosFrom, "192.0.2.77|somebody", netops.Failed, nothing + ": the device does not tell where", "scheduler add"},
		{"entry not there", netops.PortDisable, rosEntry, "0", netops.Failed, nothing, "ethernet disable [find where name=\"ether5\"]; :put"},
		{"uptime not read", netops.Reboot, rosUptime, "a while", netops.Failed, nothing + ": the uptime cannot be read", "/system reboot"},
		{"restart refused", netops.Reboot, "/system reboot", "failure: not now", netops.Failed, nothing + ": the device did not accept the restart", ""},
		{"check refused", netops.Firmware, check, "failure: no connection", netops.Failed, nothing + ": the check for a new version failed", download},
		{"download refused", netops.Firmware, download, "failure: disk is full", netops.Failed, "The download of RouterOS 7.16.2 failed", "/system reboot"},
		{"restart after the download refused", netops.Firmware, "/system reboot", "failure: not now", netops.Failed, "RouterOS 7.16.2 is downloaded and will be installed at its next restart", ""},
		{"no answer about the version", netops.Firmware, status, "", netops.Failed, nothing + ": the check for a new version did not end", download},
	} {
		t.Run(c.name, func(t *testing.T) {
			d, r := netopstest.NewRouterOS(t, func(d *netopstest.RouterOS) { d.Answers = map[string]string{c.cmd: c.answer} }), &rec{}
			j := r.job("mikrotik", c.op, "ether5", &d.Server)
			j.Time.Offer = 200 * time.Millisecond
			want(t, j.Run(context.Background()), c.status, c.text)
			if sent := strings.Join(d.Commands(), "\n"); c.never != "" && strings.Contains(sent, c.never) {
				t.Errorf("sent %q:\n%s", c.never, sent)
			}
			if d.Off("ether5") {
				t.Error("the port is off")
			}
		})
	}

	// the removal of the safety entry is confirmed, but the entry stays
	d, r := netopstest.NewRouterOS(t, func(d *netopstest.RouterOS) { d.Answers = map[string]string{rosRemove: "wz-ok"} }), &rec{}
	j := r.job("mikrotik", netops.PortDisable, "ether5", &d.Server)
	j.Time.Safety, j.Time.Grace = 200*time.Millisecond, 200*time.Millisecond
	want(t, j.Run(context.Background()), netops.Failed, "may still be on the device")
	if r.left() == "" {
		t.Error("the note about the safety entry is gone")
	}

	// a port that does not switch on
	d, r = netopstest.NewRouterOS(t, func(d *netopstest.RouterOS) { d.Ports["ether5"], d.Stuck = true, true }), &rec{}
	want(t, r.job("mikrotik", netops.PortEnable, "ether5", &d.Server).Run(context.Background()), netops.Failed, "it is still off")
	// a port that is off already
	want(t, r.job("mikrotik", netops.PortDisable, "ether5", &d.Server).Run(context.Background()), netops.Done, "already off")

	// the download breaks off
	d, r = netopstest.NewRouterOS(t), &rec{}
	d.With(func() { d.Answers = map[string]string{download: "ERROR: connection lost"} })
	j = r.job("mikrotik", netops.Firmware, "", &d.Server)
	j.Time.Offer = 200 * time.Millisecond
	want(t, j.Run(context.Background()), netops.Failed, "was not downloaded completely")
	if slices.Contains(d.Commands(), "/system reboot") {
		t.Error("restarted without the new version")
	}
}

func TestCiscoAnswers(t *testing.T) {
	const (
		nothing = "Nothing was changed"
		portCfg = "show running-config interface " + iosPort
		ios     = "Cisco IOS Software, C2960 Software\n"
	)
	for _, c := range []struct{ name, op, cmd, answer, text string }{
		{"refused", netops.PortDisable, portCfg, "% Invalid input detected at '^' marker.\n", nothing + ": the device answered: % Invalid input"},
		{"another port", netops.PortDisable, portCfg, "interface GigabitEthernet0/4\n switchport mode access\nend\n", nothing + ": the device shows another port"},
		{"no port", netops.PortDisable, portCfg, "Building configuration...\nend\n", nothing + ": the device has no port"},
		{"the port twice", netops.PortDisable, portCfg, "interface " + iosPort + "\ninterface " + iosPort + "\nend\n", nothing + ": the device has no port"},
		{"configuration cut", netops.PortDisable, "show running-config", "version 15.0\ninterface " + iosPort + "\n switchport mode access\n", nothing + ": the running configuration cannot be read completely"},
		{"own login not marked", netops.PortDisable, "show users", "   1 vty 0     writer     idle   00:00:00 10.0.0.250\n", nothing + ": the device does not tell where"},
		{"two logins marked", netops.PortDisable, "show users", "*  1 vty 0  a  idle  00:00:00 10.0.0.250\n*  2 vty 1  b  idle  00:00:00 10.0.0.251\n", nothing + ": the device does not tell where"},
		{"no uptime", netops.Reboot, "show version", ios, nothing + ": the uptime cannot be read"},
		{"strange uptime", netops.Reboot, "show version", ios + "SW1 uptime is a while\n", nothing + ": the uptime cannot be read: a while"},
		{"IOS XR", netops.Reboot, "show version", "Cisco IOS XR Software\nCisco IOS Software\nSW1 uptime is 1 day\n", nothing + ": the device does not answer like Cisco IOS"},
		{"restart scheduled already", netops.Reboot, "show reload", "Reload scheduled for 10:20:30 UTC Tue Dec 22 2026 (in 9 minutes)\n", nothing + ": a restart is already scheduled"},
		{"restart not told", netops.Reboot, "show reload", "\n", nothing + ": the device does not tell whether a restart is scheduled"},
		{"restart not accepted", netops.Reboot, "reload", "", nothing + ": the device did not accept the restart"},
	} {
		t.Run(c.name, func(t *testing.T) {
			d, r := netopstest.NewIOS(t, func(d *netopstest.IOS) { d.Answers = map[string]string{c.cmd: c.answer} }), &rec{}
			want(t, r.job("cisco", c.op, iosPort, &d.Server).Run(context.Background()), netops.Failed, c.text)
			for _, x := range []string{"configure terminal", "reload in 10", "(confirm)"} {
				if slices.Contains(d.Commands(), x) {
					t.Errorf("sent %q", x)
				}
			}
		})
	}

	// a long configuration may have lines like refusals
	d, r := netopstest.NewIOS(t, func(d *netopstest.IOS) { d.Extra += "banner motd ^C\n% keep out\n^C\n" }), &rec{}
	want(t, r.job("cisco", netops.PortDisable, iosPort, &d.Server).Run(context.Background()), netops.Done, "is off")
	n := len(d.Commands())
	want(t, r.job("cisco", netops.PortDisable, iosPort, &d.Server).Run(context.Background()), netops.Done, "already off")
	if slices.Contains(d.Commands()[n:], "configure terminal") {
		t.Error("changed a port that was off")
	}

	d, r = netopstest.NewIOS(t, func(d *netopstest.IOS) { d.Ports[iosPort], d.Startup[iosPort], d.Stuck = true, true, true }), &rec{}
	want(t, r.job("cisco", netops.PortEnable, iosPort, &d.Server).Run(context.Background()), netops.Failed, "it is still off")
}

// TestRefusedLater: a login that is refused after the first change is not
// tried again and again (the device could lock it), and an error of the
// download ends the wait for it.
func TestRefusedLater(t *testing.T) {
	quickly := func(j *netops.Job, text string) {
		t.Helper()
		j.Time.Safety, j.Time.Grace, j.Time.Boot, j.Time.Offer = 10*time.Second, 10*time.Second, 10*time.Second, 10*time.Second
		start := time.Now()
		want(t, j.Run(context.Background()), netops.Failed, text)
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("%s of %s took %v", j.Op, j.Vendor, d)
		}
	}
	ros := func(op string, change func(*netopstest.RouterOS)) (*netops.Job, *rec) {
		d, r := netopstest.NewRouterOS(t), &rec{}
		j, once := r.job("mikrotik", op, "ether5", &d.Server), false
		first := func() {
			if !once {
				once = true
				change(d)
			}
		}
		j.Still = func(context.Context) error { first(); return nil }
		safety := j.Safety
		j.Safety = func(ctx context.Context, s string) error { first(); return safety(ctx, s) }
		return j, r
	}
	locked := func(d *netopstest.RouterOS) { d.AddLogin("writer", "changed") }
	j, r := ros(netops.PortDisable, locked)
	quickly(j, "may still be on the device")
	if r.left() == "" {
		t.Error("the note about the safety entry is gone")
	}
	j, _ = ros(netops.Reboot, locked)
	quickly(j, "could not be reached again")
	j, _ = ros(netops.Firmware, func(d *netopstest.RouterOS) { d.With(func() { d.Status = "ERROR: not enough space" }) })
	quickly(j, "was not downloaded completely")

	d, r := netopstest.NewIOS(t), &rec{}
	j = r.job("cisco", netops.PortDisable, iosPort, &d.Server)
	safety := j.Safety
	j.Safety = func(ctx context.Context, s string) error { d.AddLogin("writer", "changed"); return safety(ctx, s) }
	quickly(j, "may still be scheduled")
}
