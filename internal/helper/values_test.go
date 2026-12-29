package helper

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Without a request the helper does nothing and says nothing.
func TestNoRequest(t *testing.T) {
	h, fs := newHelper(t)
	for range 2 {
		if err := h.Handle(context.Background()); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadResult(h.DataDir); err == nil || len(fs.cmds) != 0 {
			t.Fatalf("something was done: %v", fs.cmds)
		}
		_ = os.MkdirAll(filepath.Join(h.DataDir, "helper"), 0o750) // the folder, still no request
	}
}

func TestTimeZoneNames(t *testing.T) {
	for z, ok := range map[string]bool{"Europe/Belgrade": true, "UTC": true, "America/Argentina/Buenos_Aires": true,
		"": false, "Local": false, "../etc/passwd": false, "/etc/localtime": false, "Europe/Nowhere": false, "Europe/Belgrade ": false} {
		if err := ValidTimeZone(z); (err == nil) != ok {
			t.Errorf("%q: %v", z, err)
		}
	}
}

func TestNetworkValues(t *testing.T) {
	good := func() NetworkConfig {
		return NetworkConfig{Address: "192.168.1.20/24", Gateway: "192.168.1.1", DNS: []string{"1.1.1.1", "9.9.9.9"}, Hostname: "watchzit-1"}
	}
	for name, change := range map[string]func(*NetworkConfig){
		"host name with a line":  func(c *NetworkConfig) { c.Hostname = "a\nb" },
		"host name with a dash":  func(c *NetworkConfig) { c.Hostname = "-a" },
		"address without prefix": func(c *NetworkConfig) { c.Address = "192.168.1.20" },
		"IPv6 address":           func(c *NetworkConfig) { c.Address, c.Gateway = "2001:db8::2/64", "2001:db8::1" },
		"network too large":      func(c *NetworkConfig) { c.Address, c.Gateway = "10.0.0.2/7", "10.0.0.1" },
		"network too small":      func(c *NetworkConfig) { c.Address, c.Gateway = "10.0.0.2/31", "10.0.0.3" },
		"no gateway":             func(c *NetworkConfig) { c.Gateway = "" },
		"gateway elsewhere":      func(c *NetworkConfig) { c.Gateway = "192.168.2.1" },
		"gateway is itself":      func(c *NetworkConfig) { c.Gateway = "192.168.1.20" },
		"no DNS":                 func(c *NetworkConfig) { c.DNS = nil },
		"four DNS servers":       func(c *NetworkConfig) { c.DNS = []string{"1.1.1.1", "1.1.1.2", "1.1.1.3", "1.1.1.4"} },
		"DNS by name":            func(c *NetworkConfig) { c.DNS = []string{"dns.example.com"} },
		"DNS with a line":        func(c *NetworkConfig) { c.DNS = []string{"1.1.1.1\n[Match]"} },
		"IPv6 DNS":               func(c *NetworkConfig) { c.DNS = []string{"2001:db8::1"} },
	} {
		c := good()
		change(&c)
		if c.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
	c := good()
	if err := c.Validate(); err != nil {
		t.Error(err)
	}
	if err := (&NetworkConfig{DHCP: true, Hostname: "watchzit"}).Validate(); err != nil {
		t.Errorf("DHCP: %v", err)
	}
	if (&NetworkConfig{DHCP: true, Hostname: "a b"}).Validate() == nil {
		t.Error("DHCP with a bad host name accepted")
	}
}

func TestSSHValues(t *testing.T) {
	for port, ok := range map[int]bool{0: true, 22: true, 65535: true, -1: false, 65536: false, 443: false, 8443: false, 5432: false} {
		c := SSHConfig{Port: port}
		if err := c.Validate(); (err == nil) != ok {
			t.Errorf("port %d: %v", port, err)
		}
		if port == 0 && c.Port != 22 {
			t.Errorf("default port %d", c.Port)
		}
	}
}

// Requests without what they ask for change nothing.
func TestIncompleteRequests(t *testing.T) {
	h, fs := newHelper(t)
	_ = os.WriteFile(filepath.Join(h.Root, ApplianceMarker), nil, 0o644)
	for _, a := range []string{ActionSSH, ActionNetwork, "format-disk"} {
		if r := h.submit(t, Request{Action: a}); r.Status != "failed" {
			t.Errorf("%s: %+v", a, r)
		}
	}
	if len(fs.cmds) != 0 {
		t.Fatalf("ran %v", fs.cmds)
	}
}

// Without a default route it is the first Ethernet interface; settings that
// do not work are taken back.
func TestNetworkUndone(t *testing.T) {
	h, fs := newHelper(t)
	_ = os.WriteFile(filepath.Join(h.Root, ApplianceMarker), nil, 0o644)
	bad := false
	lease := "10.0.0.77/24"
	netStep = time.Millisecond
	t.Cleanup(func() { netStep = 2 * time.Second })
	h.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		_, _ = fs.run(ctx, name, args...)
		switch {
		case name == "ip" && args[0] == "-4":
			if lease == "" {
				return nil, nil
			}
			return []byte("2: ens3    inet " + lease + " brd 10.0.0.255 scope global dynamic ens3\n"), nil
		case name == "ip" && args[1] == "route":
			return []byte(`[]`), nil
		case name == "ip":
			return []byte(`[{"ifname":"lo","link_type":"loopback"},{"ifname":"ens3","link_type":"ether"},{"ifname":"ens4","link_type":"ether"}]`), nil
		case name == "networkctl" && args[0] == "reconfigure" && bad:
			return nil, errors.New("no")
		}
		return nil, nil
	}
	file := filepath.Join(h.Root, NetworkFile)
	bad = true
	if r := h.submit(t, Request{Action: ActionNetwork, Network: &NetworkConfig{DHCP: true}}); r.Status != "failed" || !strings.Contains(r.Message, "previous ones are back") {
		t.Fatalf("%+v", r)
	}
	if _, err := os.Stat(file); err == nil {
		t.Fatal("the file stays although there was none")
	}
	bad = false
	if r := h.submit(t, Request{Action: ActionNetwork, Network: &NetworkConfig{DHCP: true}}); r.Status != "done" {
		t.Fatalf("%+v", r)
	}
	before, _ := os.ReadFile(file)
	if !strings.Contains(string(before), "Name=ens3\n") {
		t.Fatalf("interface:\n%s", before)
	}
	bad = true
	if r := h.submit(t, Request{Action: ActionNetwork, Network: &NetworkConfig{Address: "10.0.0.2/24", Gateway: "10.0.0.1", DNS: []string{"10.0.0.1"}}}); r.Status != "failed" {
		t.Fatalf("%+v", r)
	}
	if b, _ := os.ReadFile(file); string(b) != string(before) {
		t.Fatalf("not taken back:\n%s", b)
	}
	// a static address works, then DHCP without a server is taken back and
	// the name is not changed
	bad = false
	if r := h.submit(t, Request{Action: ActionNetwork, Network: &NetworkConfig{Address: "10.0.0.2/24", Gateway: "10.0.0.1", DNS: []string{"10.0.0.1"}}}); r.Status != "done" {
		t.Fatalf("%+v", r)
	}
	before, _ = os.ReadFile(file)
	lease = ""
	if r := h.submit(t, Request{Action: ActionNetwork, Network: &NetworkConfig{DHCP: true, Hostname: "newname"}}); r.Status != "failed" || !strings.Contains(r.Message, "DHCP") {
		t.Fatalf("no lease: %+v", r)
	}
	if b, _ := os.ReadFile(file); string(b) != string(before) || fs.ran("newname") {
		t.Fatalf("not taken back:\n%s\n%v", b, fs.cmds)
	}
}

// RHEL systems: the status with and without pending updates, a source that
// does not answer, automatic updates on and off.
func TestOSUpdatesDNF(t *testing.T) {
	h, fs := newHelper(t)
	if r := h.submit(t, Request{Action: ActionOSStatus}); r.Status != "failed" || !strings.Contains(r.Message, "package manager") {
		t.Fatalf("no package manager: %+v", r)
	}
	_ = os.WriteFile(filepath.Join(h.Root, "usr/bin/dnf"), nil, 0o755)
	var check error
	list := ""
	h.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		_, _ = fs.run(ctx, name, args...)
		if name == "dnf" && args[len(args)-1] == "check-update" {
			return []byte(list), check
		}
		return nil, nil
	}
	list, check = "openssl.x86_64  1:3.5.1-2.el9  baseos\nkernel.x86_64  5.14.0-600.el9  baseos\n", errors.New("dnf: exit status 100: ")
	if r := h.submit(t, Request{Action: ActionOSStatus}); r.Status != "done" {
		t.Fatalf("%+v", r)
	}
	if st, err := ReadOSStatus(h.DataDir); err != nil || st.Pending != 2 || st.Manager != "dnf" || st.Error != "" {
		t.Fatalf("%+v %v", st, err)
	}
	list, check = "", errors.New("dnf: exit status 1: no network")
	h.submit(t, Request{Action: ActionOSStatus})
	if st, _ := ReadOSStatus(h.DataDir); !strings.Contains(st.Error, "no network") {
		t.Fatalf("a source that does not answer: %+v", st)
	}
	check = nil
	conf := filepath.Join(h.Root, dnfAutoConf)
	_ = os.MkdirAll(filepath.Dir(conf), 0o755)
	_ = os.WriteFile(conf, []byte("[commands]\napply_updates = no\n"), 0o644)
	if r := h.submit(t, Request{Action: ActionOSAuto, Enable: true}); r.Status != "done" || !fs.ran("systemctl enable --now dnf-automatic.timer") {
		t.Fatalf("on: %+v", r)
	}
	on, _ := os.ReadFile(conf)
	if !strings.Contains(string(on), "apply_updates = yes") || !strings.Contains(string(on), "upgrade_type = security") {
		t.Fatalf("configuration:\n%s", on)
	}
	_ = os.WriteFile(conf, []byte("own"), 0o644)
	if r := h.submit(t, Request{Action: ActionOSAuto}); r.Status != "done" || !fs.ran("systemctl disable --now dnf-automatic.timer") {
		t.Fatalf("off: %+v", r)
	}
	if b, _ := os.ReadFile(conf); string(b) != "own" {
		t.Fatal("switching off changed the configuration")
	}
}
