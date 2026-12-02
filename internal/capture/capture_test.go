package capture

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func check(t *testing.T, f *Finding) {
	t.Helper()
	if f.Packets != len(frames()) {
		t.Errorf("packets %d, want %d", f.Packets, len(frames()))
	}
	if f.First.Unix() != 1764500000 || f.Last.Unix() != 1764500000+int64(len(frames())-1) {
		t.Errorf("times %v – %v", f.First, f.Last)
	}
	byName := map[string]Neighbour{}
	for _, n := range f.Neighbours {
		byName[n.Name] = n
	}
	l := byName["core-sw1"]
	if l.Via != "LLDP" || l.Port != "Gi1/0/12" || l.PortDesc != "GigabitEthernet1/0/12" || l.Address != "10.0.0.2" || l.VLAN != 20 ||
		l.Platform != "Cisco IOS Software, C9300" || l.Caps != "bridge, router" {
		t.Errorf("LLDP neighbour %+v", l)
	}
	c := byName["dist-sw2.example"]
	if c.Via != "CDP" || c.Port != "TenGigabitEthernet1/1/1" || c.Address != "10.0.0.3" || c.VLAN != 30 || c.Platform != "cisco WS-C3850" || c.Caps != "switch, IGMP" {
		t.Errorf("CDP neighbour %+v", c)
	}
	if len(f.Roots) != 2 || f.Roots[0].VLAN != 0 || f.Roots[0].Root != "4096/00:11:22:33:44:55" || f.Roots[0].Protocol != "RSTP" ||
		f.Roots[1].VLAN != 20 || f.Roots[1].Protocol != "Rapid PVST+" || f.Roots[1].Bridge != "32768/00:11:22:33:44:8c" {
		t.Errorf("roots %+v", f.Roots)
	}
	if f.Gateway != "10.0.0.1" {
		t.Errorf("gateway %q", f.Gateway)
	}
	hosts := map[string]Host{}
	for _, h := range f.Hosts {
		hosts[h.MAC] = h
	}
	if h := hosts["3c:52:82:00:00:01"]; h.Name != "pc-ana" || strings.Join(h.IPs, ",") != "10.0.0.50" || h.Vendor != "MSFT 5.0" {
		t.Errorf("DHCP host %+v", h)
	}
	if h := hosts["3c:52:82:00:00:02"]; h.Name != "printer-2" || h.VLAN != 0 && h.VLAN != 20 {
		t.Errorf("mDNS host %+v", h)
	}
	if h := hosts["3c:52:82:00:00:03"]; h.Name != "FILESRV" {
		t.Errorf("NetBIOS host %+v", h)
	}
	if h := hosts["00:0c:42:aa:bb:cc"]; h.Vendor != "MikroTik" || strings.Join(h.IPs, ",") != "10.0.0.1" {
		t.Errorf("router %+v", h)
	}
	if h := hosts["00:11:22:33:44:8c"]; h.Name != "core-sw1" {
		t.Errorf("LLDP sender as host %+v", h)
	}
}

func TestReadPcap(t *testing.T) {
	f, err := Read(bytes.NewReader(pcapFile(frames())))
	if err != nil {
		t.Fatal(err)
	}
	if f.Format != "pcap" {
		t.Errorf("format %q", f.Format)
	}
	check(t, f)
}

func TestReadPcapNG(t *testing.T) {
	f, err := Read(bytes.NewReader(pcapngFile(frames())))
	if err != nil {
		t.Fatal(err)
	}
	if f.Format != "pcapng" {
		t.Errorf("format %q", f.Format)
	}
	check(t, f)
}

func TestReadDamaged(t *testing.T) {
	if _, err := Read(strings.NewReader("hello, this is not a capture")); err != ErrFormat {
		t.Fatalf("text: %v", err)
	}
	full := pcapFile(frames())
	// cut in the middle of the last packet: what came before is kept
	f, err := Read(bytes.NewReader(full[:len(full)-10]))
	if err != nil || f.Packets != len(frames())-1 {
		t.Fatalf("cut capture: %v, %d packets", err, f.Packets)
	}
	// a record that claims a huge length
	bad := append([]byte(nil), full[:24]...)
	bad = append(bad, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0x7f, 0, 0, 0, 0)
	if _, err := Read(bytes.NewReader(bad)); err == nil {
		t.Fatal("a huge record was read")
	}
}

func TestVendor(t *testing.T) {
	for m, want := range map[string]string{"00:50:56:01:02:03": "VMware", "02:42:ac:11:00:02": "Docker container", "da:a1:19:00:00:01": "random or virtual address", "3c:52:82:00:00:01": ""} {
		if got := Vendor(m); got != want {
			t.Errorf("%s: %q, want %q", m, got, want)
		}
	}
	_ = time.Now
}

func FuzzRead(f *testing.F) {
	f.Add(pcapFile(frames()))
	f.Add(pcapngFile(frames()))
	f.Add([]byte{0xd4, 0xc3, 0xb2, 0xa1})
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := Read(bytes.NewReader(b))
		if err == nil && (len(r.Hosts) > MaxHosts || r.Packets < 0) {
			t.Fatal("bounds")
		}
	})
}

// TestGatewayOnBusyServer: a capture taken on a server many hosts talk to
// (they all ask for its address) still names the router: the host whose
// frames carry packets of other addresses.
func TestGatewayOnBusyServer(t *testing.T) {
	fs := [][]byte{
		arpFrame("3c:52:82:00:00:01", "10.0.0.50", "10.0.0.9"),
		arpFrame("3c:52:82:00:00:02", "10.0.0.51", "10.0.0.9"),
		arpFrame("3c:52:82:00:00:03", "10.0.0.52", "10.0.0.9"),
		arpFrame("3c:52:82:00:00:04", "10.0.0.53", "10.0.0.9"),
		arpFrame("00:0c:42:aa:bb:cc", "10.0.0.1", "10.0.0.9"),
	}
	for _, src := range []string{"1.1.1.1", "8.8.8.8", "9.9.9.9", "52.1.2.3"} {
		fs = append(fs, eth("3c:52:82:00:00:09", "00:0c:42:aa:bb:cc", 0x0800, udp(src, "10.0.0.9", 53, 40000, []byte("answer"))))
	}
	f, err := Read(bytes.NewReader(pcapFile(fs)))
	if err != nil {
		t.Fatal(err)
	}
	if f.Gateway != "10.0.0.1" {
		t.Fatalf("gateway %q, want 10.0.0.1", f.Gateway)
	}
}
