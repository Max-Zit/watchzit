package cfgbackup

import (
	"strings"
	"testing"
)

func TestPortUseMikroTik(t *testing.T) {
	c := `# software id = X
/interface ethernet set [ find default-name=ether1 ] name=WAN1
/interface vlan add interface=ether6 name=v10 vlan-id=10
/interface pppoe-client add interface=ether7 name=pppoe-out1 user=x
/interface bonding add mode=802.3ad name=bond1 slaves=ether3,ether4
/interface list member add interface=ether8 list=WAN
/ip address add address=10.0.0.1/24 interface=ether2 network=10.0.0.0
/ip address add address=10.9.0.1/24 interface=v10 network=10.9.0.0
/ip dhcp-client add interface=WAN1
/ip dhcp-client add disabled=yes interface=ether5
/ip route add gateway=10.0.0.254
/ip route add dst-address=172.16.0.0/12 gateway=10.0.0.253
/ip route add dst-address=192.168.5.0/24 gateway=bond1
`
	if !Complete(MikroTik, c) || Complete(MikroTik, "not enough permissions (9)\n") {
		t.Fatal("complete")
	}
	for port, want := range map[string]PortUse{"WAN1": {Uplink: true}, "ether3": {LAG: true}, "ether5": {}, "ether7": {Uplink: true}, "ether8": {Uplink: true}} {
		if u := UseOf(MikroTik, c, port); u.LAG != want.LAG || u.Uplink != want.Uplink || len(u.Addrs) != 0 {
			t.Errorf("%s: %+v", port, u)
		}
	}
	if u := UseOf(MikroTik, c, "ether2"); len(u.Addrs) != 1 || u.Uplink {
		t.Errorf("ether2: %+v", u)
	}
	if u := UseOf(MikroTik, c, "ether6"); len(u.Addrs) != 1 || u.Addrs[0].String() != "10.9.0.1/24" {
		t.Errorf("ether6 (VLAN over it): %+v", u)
	}
	if g := Gateways(MikroTik, c); len(g) != 3 || g[2].If != "bond1" || g[2].Via.IsValid() || g[0].Dst.String() != "0.0.0.0/0" || g[1].Via.String() != "10.0.0.253" {
		t.Errorf("gateways: %+v", g)
	}
}

func TestPortUseCisco(t *testing.T) {
	c := `version 15.2
interface Port-channel1
 switchport mode trunk
interface GigabitEthernet0/1
 channel-group 1 mode active
interface GigabitEthernet0/2
 no switchport
 ip address 10.1.0.1 255.255.255.252
interface GigabitEthernet0/3
 no ip address
interface GigabitEthernet0/3.10
 ip address 10.3.0.1 255.255.255.0
interface GigabitEthernet0/4
 ip address dhcp
interface GigabitEthernet0/11
 switchport access vlan 5
ip default-gateway 10.0.0.254
ip route 10.8.0.0 255.255.0.0 GigabitEthernet0/2 10.1.0.2
end
`
	if !Complete(Cisco, c) || Complete(Cisco, c[:len(c)-6]) || Complete(Cisco, "% Invalid input detected\n") {
		t.Fatal("complete")
	}
	if u := UseOf(Cisco, c, "Gi0/1"); !u.LAG {
		t.Errorf("LAG member by its short name: %+v", u)
	}
	if u := UseOf(Cisco, c, "GigabitEthernet0/2"); len(u.Addrs) != 1 {
		t.Errorf("routed: %+v", u)
	}
	if u := UseOf(Cisco, c, "Gi0/3"); len(u.Addrs) != 1 {
		t.Errorf("subinterface: %+v", u)
	}
	if u := UseOf(Cisco, c, "Gi0/4"); !u.Uplink {
		t.Errorf("dhcp: %+v", u)
	}
	if u := UseOf(Cisco, c, "Gi0/11"); u.LAG || u.Uplink || len(u.Addrs) != 0 {
		t.Errorf("access port: %+v", u)
	}
	if g := Gateways(Cisco, c); len(g) != 2 || g[0].Via.String() != "10.0.0.254" || g[1].Dst.String() != "10.8.0.0/16" || g[1].Via.String() != "10.1.0.2" || g[1].If != "GigabitEthernet0/2" {
		t.Errorf("gateways: %+v", g)
	}
	for _, x := range [][3]string{{"Gi0/1", "GigabitEthernet0/1", "y"}, {"Gi0/1", "GigabitEthernet0/11", ""}, {"Te1/0/1", "GigabitEthernet1/0/1", ""}, {"Vlan1", "Vlan1", "y"}} {
		if SameCiscoPort(x[0], x[1]) != (x[2] == "y") {
			t.Errorf("%v", x)
		}
	}
}

func TestPortVLANs(t *testing.T) {
	c := `/interface vlan add interface=ether5 name=v10 vlan-id=10
/interface vlan add interface=v10 name=v10-20 vlan-id=20
/interface macvlan add interface=v10 name=mac1
/interface vlan add interface=bridge1 name=mgmt vlan-id=99
`
	if u := UseOf(MikroTik, c, "ether5"); strings.Join(u.Over, " ") != "v10 v10-20 mac1" || u.Uplink || u.LAG || len(u.WAN) != 0 {
		t.Errorf("MikroTik: %+v", u)
	}
	if p := Parents(MikroTik, c); p["v10-20"] != "v10" || p["mgmt"] != "bridge1" || len(p) != 4 {
		t.Errorf("parents: %v", p)
	}
	if u := UseOf(Cisco, "interface GigabitEthernet0/5\ninterface GigabitEthernet0/5.10\n encapsulation dot1Q 10\nend\n", "Gi0/5"); strings.Join(u.Over, " ") != "GigabitEthernet0/5.10" {
		t.Errorf("Cisco: %+v", u)
	}
}

// An uplink on the bridge or VLAN the port is in.
func TestPortWAN(t *testing.T) {
	ports := "/interface bridge port add bridge=bridge-wan interface=ether5\n/interface bridge port add bridge=bridge1 interface=ether4\n/interface vlan add interface=bridge-wan name=vw vlan-id=7\n"
	for add, want := range map[string]string{
		"": "", "/ip dhcp-client add interface=bridge-wan\n": "bridge-wan", "/ip dhcp-client add interface=vw\n": "vw",
		"/interface list member add interface=bridge-wan list=WAN\n":         "bridge-wan",
		"/interface pppoe-client add interface=bridge-wan name=pppoe-out1\n": "bridge-wan vw",
		"/ip dhcp-client add disabled=yes interface=bridge-wan\n":            "",
	} {
		if u := UseOf(MikroTik, ports+add, "ether5"); strings.Join(u.WAN, " ") != want || u.Uplink {
			t.Errorf("%q: %+v", add, u)
		}
		if u := UseOf(MikroTik, ports+add, "ether4"); len(u.WAN) != 0 {
			t.Errorf("the other bridge, %q: %+v", add, u)
		}
	}
	for port, want := range map[string]string{
		" switchport access vlan 7\n switchport mode access\n":           "Vlan7",
		" switchport mode access\n":                                      "",
		" switchport mode trunk\n":                                       "Vlan7",
		" switchport trunk allowed vlan 1,5-9\n switchport mode trunk\n": "Vlan7",
		" switchport trunk allowed vlan 1-3\n switchport trunk allowed vlan add 7\n switchport mode trunk\n": "Vlan7",
		" switchport trunk allowed vlan 1-3\n switchport mode trunk\n":                                       "",
		" switchport voice vlan 7\n": "Vlan7",
	} {
		c := "interface GigabitEthernet0/5\n" + port + "interface Vlan7\n ip address dhcp\ninterface Vlan8\n ip address 10.8.0.1 255.255.255.0\nend\n"
		if u := UseOf(Cisco, c, "GigabitEthernet0/5"); strings.Join(u.WAN, " ") != want {
			t.Errorf("%q: %+v", port, u)
		}
	}
}

func TestRoutesByInterface(t *testing.T) {
	g := Gateways(MikroTik, "/ip route add gateway=ether5\n/ip route add dst-address=10.9.0.0/16 gateway=10.0.0.9%ether3\n/ip route add blackhole dst-address=10.8.0.0/16\n")
	if len(g) != 3 || g[0].If != "ether5" || g[0].Via.IsValid() || g[1].If != "ether3" || g[1].Via.String() != "10.0.0.9" || g[2].If != "" || g[2].Via.IsValid() {
		t.Errorf("MikroTik: %+v", g)
	}
	g = Gateways(Cisco, "ip route 10.9.0.0 255.255.0.0 Vlan10\nip route 0.0.0.0 0.0.0.0 10.0.0.254 200\n")
	if len(g) != 2 || g[0].If != "Vlan10" || g[0].Via.IsValid() || g[1].Via.String() != "10.0.0.254" || g[1].If != "" {
		t.Errorf("Cisco: %+v", g)
	}
	for c, want := range map[string]bool{"/routing ospf interface-template add area=a networks=10.0.0.0/8\n": true, "/routing bgp connection add remote.address=10.0.0.1\n": true,
		"/routing bgp template set default as=65530\n": false, "/routing rip instance add disabled=yes name=r\n": false, "/ip route add gateway=10.0.0.1\n": false} {
		if Dynamic(MikroTik, c) != want {
			t.Errorf("%q", c)
		}
	}
	if !Dynamic(Cisco, "router eigrp 10\n network 10.0.0.0\n") || Dynamic(Cisco, "ip routing\n") {
		t.Error("Cisco dynamic")
	}
}
