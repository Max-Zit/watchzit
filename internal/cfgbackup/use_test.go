package cfgbackup

import "testing"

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
	if g := Gateways(MikroTik, c); len(g) != 2 || g[0].Dst.String() != "0.0.0.0/0" || g[1].Via.String() != "10.0.0.253" {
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
	if g := Gateways(Cisco, c); len(g) != 2 || g[0].Via.String() != "10.0.0.254" || g[1].Dst.String() != "10.8.0.0/16" || g[1].Via.String() != "10.1.0.2" {
		t.Errorf("gateways: %+v", g)
	}
	for _, x := range [][3]string{{"Gi0/1", "GigabitEthernet0/1", "y"}, {"Gi0/1", "GigabitEthernet0/11", ""}, {"Te1/0/1", "GigabitEthernet1/0/1", ""}, {"Vlan1", "Vlan1", "y"}} {
		if SameCiscoPort(x[0], x[1]) != (x[2] == "y") {
			t.Errorf("%v", x)
		}
	}
}
