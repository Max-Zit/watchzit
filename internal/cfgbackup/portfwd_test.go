package cfgbackup

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"unicode"
)

func forwardList(method, text string) string {
	var b strings.Builder
	for _, p := range PortForwards(context.Background(), method, text) {
		fmt.Fprintf(&b, "%s|%s|%s > %s|%s %s %v %q\n", p.ExternalIP, p.ExternalInterface, p.ExternalPort, p.InternalIP, p.InternalPort, p.Protocol, p.Enabled, p.Comment)
	}
	return b.String()
}

func TestPortForwards(t *testing.T) {
	for _, x := range []struct{ method, text, want string }{
		{MikroTik, `/ip firewall nat add action=masquerade chain=srcnat out-interface=ether1
/ip firewall nat add action=dst-nat chain=dstnat comment="web server log=1" dst-address=203.0.113.2 dst-port=80,443 in-interface=ether1 protocol=tcp to-addresses=192.168.1.10
/ip firewall nat add action=dst-nat chain=dstnat disabled=yes dst-port=8000-8010 in-interface="WAN 1" protocol=udp to-addresses=192.168.1.11 to-ports=9000-9010
/ip firewall nat add action=dst-nat chain=dstnat comment="RDP \"old\" pass: SeCr1" dst-port=3389 in-interface-list=WAN protocol=tcp to-addresses=192.168.1.12 to-ports=3389
/ip firewall nat add action=dst-nat chain=forwards comment="\D0\9F\D0\BE\D1\87\D1\82\D0\B0\r\nx" dst-address=!203.0.113.9 to-addresses=192.168.1.13-192.168.1.14
/ip firewall nat add action=netmap chain=dstnat dst-address=203.0.113.0/28 to-addresses=10.1.0.0/28
/ip firewall nat add action=redirect chain=dstnat dst-port=53 protocol=udp to-ports=53
/ip firewall nat add action=dst-nat chain=dstnat dst-port=99999 protocol=tcp to-addresses=not-an-address
/ip firewall nat add action=dst-nat chain=dstnat comment=wrapped dst-port=25 \
    protocol=tcp to-addresses=192.168.1.15
/ip firewall filter add action=accept chain=forward dst-address=1.1.1.1
`, `203.0.113.2|ether1|80,443 > 192.168.1.10|80,443 tcp true "web server log=1"
|WAN 1|8000-8010 > 192.168.1.11|9000-9010 udp false ""
|WAN|3389 > 192.168.1.12|3389 tcp true "[masked]"
|| > 192.168.1.13-192.168.1.14| any true "Почта x"
203.0.113.0/28|| > 10.1.0.0/28| any true ""
||25 > 192.168.1.15|25 tcp true "wrapped"
`},
		{FortiGate, `config system interface
    edit "wan1"
        set ip 203.0.113.2 255.255.255.0
    next
end
config firewall vip
    edit "web"
        set comment "ACME web"
        set extip 203.0.113.5
        set mappedip "192.168.1.10"
        set extintf "wan1"
        set portforward enable
        set extport 8443
        set mappedport 443
    next
    edit "one to one"
        set extip 203.0.113.6-203.0.113.7
        set mappedip "192.168.1.20-192.168.1.21" "192.168.1.30"
        set extintf "any"
        set portforward disable
        set protocol tcp
        set extport 0-65535
        set status disable
    next
    edit "lb"
        set type server-load-balance
        set server-type https
        set extip 203.0.113.8
        set extintf "wan2"
        set extport 443
        config realservers
            edit 1
                set ip 10.0.0.1
                set port 8443
            next
            edit 2
                set ip 10.0.0.2
                set port 8443
                set status disable
            next
        end
        config other
            edit 1
                set ip 10.9.9.9
            next
        end
    next
    edit "udp range"
        set comment "psk SeCr2"
        set extip 0.0.0.0
        set mappedip "192.168.1.40"
        set extintf "wan1"
        set portforward enable
        set protocol udp
        set extport 5000-5010
        set mappedport 6000-6010
    next
end
config firewall vipgrp
    edit "g"
        set member "web" "lb"
    next
end
config firewall vip6
    edit "six"
        set extip 2001:db8::5
        set mappedip "2001:db8:1::5"
    next
end
`, `203.0.113.5|wan1|8443 > 192.168.1.10|443 tcp true "ACME web"
203.0.113.6-203.0.113.7|| > 192.168.1.20-192.168.1.21| any false ""
203.0.113.6-203.0.113.7|| > 192.168.1.30| any false ""
203.0.113.8|wan2|443 > 10.0.0.1|8443 tcp true ""
203.0.113.8|wan2|443 > 10.0.0.2|8443 tcp false ""
|wan1|5000-5010 > 192.168.1.40|6000-6010 udp true "[masked]"
2001:db8::5|| > 2001:db8:1::5| any true ""
`},
		{Cisco, `hostname r
ip nat inside source list 1 interface Dialer0 overload
ip nat inside source static tcp 192.168.1.10 80 203.0.113.5 8080 extendable
ip nat inside source static udp 192.168.1.11 53 interface GigabitEthernet0/0 53
ip nat inside source static 192.168.1.12 203.0.113.6 route-map X
ip nat inside source static network 10.1.0.0 203.0.113.64 /27
ip nat inside source static network 10.2.0.0 203.0.113.96 255.255.255.224
ip nat inside source static esp 192.168.1.13 interface Dialer0
ip nat inside source static tcp 192.168.1.14 www 203.0.113.5 www
ip nat inside source static tcp
ip nat outside source static 1.1.1.1 2.2.2.2
`, `203.0.113.5||8080 > 192.168.1.10|80 tcp true ""
|GigabitEthernet0/0|53 > 192.168.1.11|53 udp true ""
203.0.113.6|| > 192.168.1.12| any true ""
203.0.113.64/27|| > 10.1.0.0/27| any true ""
203.0.113.96/27|| > 10.2.0.0/27| any true ""
|Dialer0| > 192.168.1.13| esp true ""
`},
		{Command, "/ip firewall nat add action=dst-nat to-addresses=1.1.1.1\n", ""},
	} {
		if got := forwardList(x.method, x.text); got != x.want {
			t.Errorf("%s:\n%s\nwant\n%s", x.method, got, x.want)
		}
	}
}

// TestPortForwardsKnownSecrets: a password of another line stands in the
// comment or the interface name of a rule.
func TestPortForwardsKnownSecrets(t *testing.T) {
	for _, x := range []struct{ method, text, want string }{
		{MikroTik, "/ip firewall nat add action=dst-nat chain=dstnat comment=\"guest Winter24\" dst-port=1 in-interface=wg-Winter24 to-addresses=10.0.0.1\n/ip firewall nat add action=dst-nat chain=dstnat comment=\"guest\" dst-port=2 in-interface=ether1 to-addresses=10.0.0.1\n/ppp secret add name=a password=Winter24\n",
			"|[masked]|1 > 10.0.0.1|1 any true \"[masked]\"\n|ether1|2 > 10.0.0.1|2 any true \"guest\"\n"},
		{FortiGate, "config firewall vip\nedit \"a\"\nset comment \"guest_Winter24\"\nset extip 1.1.1.1\nset mappedip \"10.0.0.1\"\nset extintf \"wan1\"\nnext\nend\nconfig x\nedit 1\nset passphrase \"Winter24\"\nnext\nend\n",
			"1.1.1.1|wan1| > 10.0.0.1| any true \"[masked]\"\n"},
	} {
		if got := forwardList(x.method, x.text); got != x.want {
			t.Errorf("%s:\n%s", x.method, got)
		}
	}
}

// FuzzPortForwards: any text gives only checked addresses and ports, and
// texts on one line.
func FuzzPortForwards(f *testing.F) {
	for _, s := range []string{mtSample, fgSample, ciSample,
		"/ip firewall nat add action=dst-nat chain=dstnat comment=\"a\\\\\" dst-port=1-2,3 to-addresses=1.1.1.1\n",
		"config firewall vip\nedit \"a\"\nset extip 1.1.1.1\nset mappedip \"2.2.2.2\"\nset portforward enable\nset extport 1-2\nend\n",
		"config firewall vip\nedit 1\nset type server-load-balance\nconfig realservers\nedit 1\nset ip 1.1.1.1\nnext\nend\nnext\nend\nend\nend\n",
		"ip nat inside source static tcp 1.1.1.1 1 interface x 2\n"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for _, m := range []string{MikroTik, FortiGate, Cisco} {
			for _, p := range PortForwards(context.Background(), m, s) {
				if p.InternalIP == "" || forwardAddr(p.InternalIP) != p.InternalIP || forwardAddr(p.ExternalIP) != p.ExternalIP ||
					forwardPorts(p.ExternalPort) != p.ExternalPort || forwardPorts(p.InternalPort) != p.InternalPort || p.Protocol == "" ||
					strings.ContainsFunc(p.Comment+p.ExternalInterface, unicode.IsControl) || p.Comment != Masked && freeSecret(p.Comment) {
					t.Fatalf("%s: %+v", m, p)
				}
			}
		}
	})
}
