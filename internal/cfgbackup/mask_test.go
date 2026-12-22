package cfgbackup

import (
	"context"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"
)

// Made-up configurations in the form real devices give them. Every secret
// contains SeCr, so no test can overlook one; the numbers tell them apart.
const (
	mtSample = `# model = RB750Gr3
# serial number = HC10000AAAA
/interface bridge add name=bridge1 comment="LAN bridge"
/interface ethernet set [ find default-name=ether1 ] comment="uplink to ISP" name=ether1-wan
/interface wireguard add listen-port=13231 name=wg1 private-key="aSeCr01aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa="
/interface wireguard peers add allowed-address=10.9.0.2/32 interface=wg1 preshared-key="bSeCr02bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb=" public-key="Pub1ccccccccccccccccccccccccccccccccccccccc="
/interface wireless security-profiles set [ find default=yes ] supplicant-identity=MikroTik wpa2-pre-shared-key=SeCr03-wlan
/interface wifi security add authentication-types=wpa2-psk,wpa3-psk name=sec1 passphrase="SeCr04 with \"quotes\" and \\"
/interface wifi add configuration.mode=ap .ssid=Office name=wifi1 security.authentication-types=wpa2-psk .passphrase=SeCr05x
/interface l2tp-client add connect-to=vpn.example.com ipsec-secret="SeCr06 = tricky password=x" name=l2tp1 password=SeCr07 use-ipsec=yes user=branch
/interface pppoe-client add interface=ether1-wan name=pppoe1 password="SeCr08\$\"x" user=isp@example.com
/interface lte apn add apn=internet password=SeCr09 user=web
/interface lte set [ find default-name=lte1 ] pin=SeCr10
/ip hotspot user add name=v11 password=SeCr11v
/ip ipsec identity add peer=peer1 secret="SeCr12"
/ip ipsec identity add comment="old psk SeCr13" peer=peer2 secret=SeCr14
/ip firewall nat add action=dst-nat chain=dstnat comment="web server" dst-port=443 protocol=tcp to-addresses=192.168.1.10
/ip firewall mangle add action=mark-routing chain=prerouting new-routing-mark=isp2 passthrough=yes
/ppp secret add name=bob password=SeCr15 profile=default-encryption
/ppp profile add name=p1 on-up=":log info SeCr16"
/snmp community set [ find default=yes ] name=SeCr17
/snmp community add addresses=10.0.0.0/8 authentication-password=SeCr18 encryption-password=SeCr19 name=SeCr20
/snmp set contact=noc@example.com enabled=yes trap-community=SeCr21
/system script add name=fetch source="/tool fetch url=\"https://x.example.com/\?t=SeCr22\"\r\
    \n:global p \"SeCr23\"\r\
    \n"
/system scheduler add interval=1d name=nightly on-event="/tool e-mail send body=SeCr24" start-time=03:00:00
/tool netwatch add down-script="SeCr25" host=1.1.1.1 up-script=SeCr26
/tool e-mail set from=noc@example.com password=SeCr27 server=10.0.0.5 user=noc
/radius add address=10.0.0.6 secret=SeCr28 service=login
/user-manager user add name=carol password=SeCr29 shared-users=1
/user-manager router add name=ap1 shared-secret=SeCr30
/routing bgp connection add name=b1 remote.address=10.0.0.7 tcp-md5-key=SeCr31
/routing ospf interface-template add auth-id=1 auth-key=SeCr32 interfaces=ether2
/container envs add key=DB_PASS list=app value=SeCr33
/container config set registry-url=https://bob:SeCr34@registry.example.com username=bob
/ip dns static add name=t.example.com text="v=SeCr35" type=TXT
/system identity set name=core-1
/zerotier set zt1 identity="ab12:0:SeCr37"
/user group add name=ops policy="local,ssh,read,!write,!password,!sensitive"
nonsense SeCr38
/tool unknown add form SeCr36="x
`
	fgSample = `#config-version=FGT60F-7.2.5-FW-build1517-230606:opmode=0:vdom=0:user=admin
#private-encryption-key=SeCr01
config system global
    set hostname "fw-1"
    set admin-server-cert "Fortinet_Factory"
end
config system interface
    edit "wan1"
        set ip 203.0.113.2 255.255.255.0
        set password ENC SeCr02aaaa==
        set description "ISP line, pppoe password SeCr03"
    next
end
config system admin
    edit "admin"
        set accprofile "super_admin"
        set password ENC SeCr04bbbb
    next
end
config system snmp community
    edit 1
        set name "SeCr05"
        config hosts
            edit 1
                set ip 10.0.0.9 255.255.255.255
            next
        end
        set events cpu-high
    next
end
config system snmp user
    edit "mon"
        set auth-pwd ENC SeCr06
        set priv-pwd ENC SeCr07
    next
end
config vpn ipsec phase1-interface
    edit "branch"
        set interface "wan1"
        set keylife 28800
        set psksecret ENC SeCr08cccc
        set remote-gw 198.51.100.7
    next
    edit "plain"
        set psksecret "SeCr09 with \"quote\" x"
        set group-authentication-secret SeCr10
    next
end
config vpn certificate local
    edit "web"
        set password ENC SeCr11
        set private-key "-----BEGIN ENCRYPTED PRIVATE KEY-----
MIIFSeCr12
set status enable
-----END ENCRYPTED PRIVATE KEY-----"
        set certificate "-----BEGIN CERTIFICATE-----
MIIDSeCr13
-----END CERTIFICATE-----"
    next
end
config user radius
    edit "nps"
        set server "10.0.0.6"
        set secret ENC SeCr14
    next
end
config user tacacs+
    edit "t"
        set key ENC SeCr25
    next
end
config user fortitoken
    edit "FTKMOB1"
        set activation-code "SeCr26"
    next
end
config user local
    edit "bob"
        set type password
        set passwd ENC SeCr15
    next
end
config wireless-controller vap
    edit "guest"
        set ssid "Guest"
        set passphrase ENC SeCr16
        set sae-password "SeCr17"
    next
end
config system automation-action
    edit "hook"
        set uri "hooks.example.com/SeCr18"
        set http-body "{\"text\": \"SeCr19\"}"
        config http-headers
            edit 1
                set key "Authorization"
                set value "Bearer SeCr20"
            next
        end
    next
end
config system replacemsg admin "pre_admin-disclaimer-text"
    set buffer "multi
SeCr21 line"
end
config router bgp
    set as 65000
    config neighbor
        edit "10.0.0.7"
            set password ENC SeCr22
        next
    end
end
config firewall policy
    edit 1
        set name "lan to wan"
        set uuid 11111111-2222-3333-4444-555555555555
        set srcintf "lan" "dmz"
        set action accept
        set comments "Guest: SeCr23!x"
    next
end
garbage SeCr24
`
	ciSample = `version 15.2
service password-encryption
hostname sw-core
!
enable secret 5 $1$SeCr$01
enable password 7 SeCr02
!
username admin privilege 15 secret 9 $9$SeCr03
username bob password 0 SeCr04 with secret words
aaa new-model
aaa authentication login default group tacacs+ local
!
crypto pki trustpoint TP-self-signed-1
 enrollment selfsigned
 rsakeypair TP-self-signed-1
!
crypto pki certificate chain TP-self-signed-1
 certificate self-signed 01
  30820330 30820218 A0030201 02020101 300D0609 2A864886 F70D0101 05050030
  5EC40500 SeCr05
  	quit
!
key chain EIGRP
 key 1
  key-string 7 SeCr06
crypto isakmp policy 10
 encryption aes 256
 hash md5
 authentication pre-share
crypto isakmp key SeCr07 address 198.51.100.7
crypto isakmp key 6 SeCr08 hostname peer.example.com
crypto ikev2 keyring KR
 peer branch
  address 198.51.100.8
  pre-shared-key local SeCr09
  pre-shared-key remote 0 SeCr10
!
crypto key pubkey-chain rsa
 named-key peer.example.com
  key-string
   30819F30 0D06092A SeCr11
   quit
interface GigabitEthernet0/1
 description uplink to ISP
 ip address 10.0.0.1 255.255.255.0
 ip ospf message-digest-key 1 md5 7 SeCr12
 ip ospf authentication message-digest
 ip ospf authentication-key SeCr13
 standby 1 authentication SeCr14
 standby 2 authentication md5 key-string 7 SeCr15
 ip nhrp authentication SeCr16
 passive-interface Vlan10
interface Dialer1
 ppp authentication chap pap callin
 ppp chap hostname isp
 ppp chap password 7 SeCr17
 ppp pap sent-username isp password 7 SeCr18
interface GigabitEthernet0/2
 description guest wifi password SeCr19
router bgp 65000
 neighbor 10.0.0.7 password 7 SeCr20
 neighbor 10.0.0.7 send-community both
snmp-server community SeCr21 RO 10
snmp-server community SeCr22 view V RW NAMEDACL
snmp-server location Server room
snmp-server host 10.0.0.9 version 2c SeCr23  cpu
snmp-server host 10.0.0.9 vrf Mgmt version 3 priv SeCr24
snmp-server user mon grp v3 auth sha SeCr25 priv aes 128 SeCr26
snmp-server enable traps snmp authentication linkdown
tacacs-server host 10.0.0.6 key 7 SeCr27
tacacs server T1
 address ipv4 10.0.0.6
 key SeCr28
radius-server host 10.0.0.6 auth-port 1812 acct-port 1813 key 7 SeCr29
radius server R1
 key 1234SeCr30
aaa server radius dynamic-author
 client 10.0.0.6 server-key 7 SeCr31
ntp authentication-key 1 md5 SeCr32 7
ntp trusted-key 1
vtp password SeCr33
archive
 path ftp://bob:SeCr34@10.0.0.5/cfg
wlan guest 1 guest
 security wpa psk set-key ascii 0 SeCr35
event manager environment _mail SeCr41
event manager applet X
 action 1.0 cli command "username x secret SeCr36"
banner motd ^C
Call us, door code SeCr37
^C
banner login #one line SeCr38#
line vty 0 4
 password 7 SeCr39
 login authentication default
some-new-command token SeCr40
end
`
)

// ordinary configurations without a secret
const (
	ciOrdinary = `version 17.9
service timestamps debug datetime msec
service timestamps log datetime msec localtime show-timezone
service password-encryption
service sequence-numbers
platform punt-keepalive disable-kernel-core
hostname sw-access-1
vrf definition Mgmt-vrf
 address-family ipv4
 exit-address-family
logging buffered 64000 informational
no logging console
aaa new-model
aaa group server radius NPS
 server name nps1
 ip radius source-interface Vlan10
aaa authentication login default group tacacs+ local
aaa authorization exec default group tacacs+ local
aaa session-id common
clock timezone CET 1 0
clock summer-time CEST recurring last Sun Mar 2:00 last Sun Oct 3:00
switch 1 provision c9300-24t
ip routing
no ip source-route
ip domain name example.com
ip name-server 10.0.0.2 10.0.0.3
ip dhcp excluded-address 10.0.20.1 10.0.20.20
ip dhcp pool Users
 network 10.0.20.0 255.255.255.0
 default-router 10.0.20.1
 dns-server 10.0.0.2 10.0.0.3
 domain-name example.com
 lease 7
 option 150 ip 10.0.0.9
ip dhcp snooping vlan 20,30
ip dhcp snooping
vtp mode transparent
spanning-tree mode rapid-pvst
spanning-tree extend system-id
spanning-tree vlan 1-4094 priority 24576
crypto pki trustpoint TP-self-signed-1
 enrollment selfsigned
 revocation-check none
 rsakeypair TP-self-signed-1
crypto ikev2 proposal P1
 encryption aes-cbc-256
 integrity sha256
 group 14
crypto isakmp policy 10
 encr aes 256
 hash sha256
 authentication pre-share
 group 14
crypto ipsec transform-set TS esp-aes 256 esp-sha256-hmac
 mode tunnel
crypto map VPN 10 ipsec-isakmp
 set peer 198.51.100.7
 set transform-set TS
 match address VPN-ACL
vlan 10
 name Management
vlan 20
 name Users
class-map match-any VOICE
 match dscp ef
policy-map UPLINK
 class VOICE
  priority percent 10
 class class-default
  fair-queue
interface Port-channel1
 description uplink to core
 switchport mode trunk
 switchport trunk allowed vlan 10,20,30
interface GigabitEthernet1/0/1
 description desk 12, floor 2
 switchport access vlan 20
 switchport mode access
 switchport voice vlan 30
 switchport port-security maximum 2
 switchport port-security violation restrict
 ip dhcp snooping limit rate 20
 storm-control broadcast level 1.00
 authentication port-control auto
 mab
 dot1x pae authenticator
 spanning-tree portfast
 spanning-tree bpduguard enable
 service-policy output UPLINK
interface GigabitEthernet1/0/24
 no switchport
 ip address 10.0.1.1 255.255.255.252
 ip ospf network point-to-point
 channel-group 1 mode active
 speed 1000
 duplex full
 shutdown
interface Vlan20
 ip address 10.0.20.1 255.255.255.0
 ip helper-address 10.0.0.2
 ip access-group USERS-IN in
 ip nat inside
 ipv6 address 2001:DB8:20::1/64
 ipv6 ospf 1 area 0
 standby version 2
 standby 20 ip 10.0.20.254
 standby 20 priority 110
 standby 20 preempt
 no ip redirects
interface Tunnel1
 ip mtu 1400
 tunnel source GigabitEthernet1/0/24
 tunnel destination 198.51.100.7
 tunnel protection ipsec profile PROF
router ospf 1
 router-id 10.0.0.1
 passive-interface default
 no passive-interface Vlan10
 network 10.0.0.0 0.0.255.255 area 0
 area 1 stub no-summary
 default-information originate
router bgp 65000
 bgp log-neighbor-changes
 neighbor 10.0.1.2 remote-as 65001
 neighbor 10.0.1.2 description core router
 neighbor 10.0.1.2 update-source Loopback0
 address-family ipv4
  network 10.0.0.0 mask 255.255.0.0
  neighbor 10.0.1.2 activate
  neighbor 10.0.1.2 route-map OUT out
 exit-address-family
ip forward-protocol nd
no ip http server
ip http secure-server
ip http authentication local
ip ssh version 2
ip nat inside source list 10 interface GigabitEthernet1/0/24 overload
ip nat inside source static tcp 10.0.20.10 443 203.0.113.5 443 extendable
ip route 0.0.0.0 0.0.0.0 10.0.1.2 name default
ip access-list extended USERS-IN
 remark users may not reach the servers
 10 deny ip 10.0.20.0 0.0.0.255 10.0.10.0 0.0.0.255 log
 20 permit tcp any host 10.0.0.80 eq 443
 permit ip any any
access-list 10 permit 10.0.20.0 0.0.0.255
ip prefix-list DEF seq 5 permit 0.0.0.0/0
route-map OUT permit 10
 match ip address prefix-list DEF
 set metric 100
 set community 65000:100 additive
logging source-interface Vlan10
logging host 10.0.0.9
logging host 10.0.0.9 transport udp port 1514
snmp-server location Building A, floor 2
snmp-server enable traps snmp linkdown linkup coldstart
snmp-server trap-source Vlan10
radius server nps1
 address ipv4 10.0.0.6 auth-port 1812 acct-port 1813
ip sla 1
 icmp-echo 8.8.8.8 source-ip 10.0.1.1
 frequency 30
ip sla schedule 1 life forever start-time now
track 1 ip sla 1 reachability
line con 0
 logging synchronous
 stopbits 1
line vty 0 4
 access-class 10 in
 exec-timeout 15 0
 login authentication default
 transport input ssh
ntp source Vlan10
ntp server 10.0.0.2 prefer
ntp server 10.0.0.3
end
`
	fgOrdinary = `#config-version=FGT60F-7.2.5-FW-build1517-230606:opmode=0:vdom=0:user=admin
config system global
    set admin-https-redirect enable
    set admin-server-cert "Fortinet_Factory"
    set alias "FortiGate-60F"
    set hostname "fw-1"
    set timezone 26
    set admintimeout 30
end
config system interface
    edit "wan1"
        set vdom "root"
        set mode static
        set ip 203.0.113.2 255.255.255.0
        set allowaccess ping https
        set type physical
        set description "ISP line, 500/500"
        set role wan
        set snmp-index 1
    next
    edit "users"
        set vdom "root"
        set ip 10.0.20.1 255.255.255.0
        set interface "internal"
        set vlanid 20
    next
end
config system dns
    set primary 1.1.1.1
    set domain "example.com"
end
config system dhcp server
    edit 1
        set dns-service default
        set default-gateway 10.0.20.1
        set netmask 255.255.255.0
        set interface "users"
        config ip-range
            edit 1
                set start-ip 10.0.20.100
                set end-ip 10.0.20.200
            next
        end
    next
end
config firewall address
    edit "srv-web"
        set uuid 11111111-2222-3333-4444-555555555555
        set type ipmask
        set subnet 10.0.10.10 255.255.255.255
        set associated-interface "dmz"
    next
    edit "update.example.com"
        set type fqdn
        set fqdn "update.example.com"
    next
end
config firewall addrgrp
    edit "servers"
        set member "srv-web" "srv-mail"
    next
end
config firewall service custom
    edit "TCP-8443"
        set category "Web Access"
        set tcp-portrange 8443
    next
end
config firewall schedule recurring
    edit "office hours"
        set start 08:00
        set end 17:00
        set day monday tuesday wednesday
    next
end
config firewall vip
    edit "web"
        set extip 203.0.113.5
        set mappedip "10.0.10.10"
        set extintf "wan1"
        set portforward enable
        set extport 443
        set mappedport 8443
    next
end
config vpn ipsec phase1-interface
    edit "branch"
        set interface "wan1"
        set ike-version 2
        set keylife 28800
        set peertype any
        set proposal aes256-sha256 aes256gcm-prfsha384
        set dhgrp 14
        set remote-gw 198.51.100.7
    next
end
config vpn ipsec phase2-interface
    edit "branch"
        set phase1name "branch"
        set src-subnet 10.0.0.0 255.255.0.0
        set dst-subnet 10.1.0.0 255.255.0.0
    next
end
config firewall policy
    edit 1
        set name "users to internet"
        set uuid 11111111-2222-3333-4444-555555555556
        set srcintf "users"
        set dstintf "wan1"
        set action accept
        set srcaddr "all"
        set dstaddr "all"
        set schedule "always"
        set service "HTTP" "HTTPS" "DNS"
        set utm-status enable
        set ssl-ssh-profile "certificate-inspection"
        set av-profile "default"
        set ips-sensor "default"
        set logtraffic all
        set nat enable
        set groups "staff"
        set comments "agreed with Ana, ticket 4711"
    next
end
config router static
    edit 1
        set gateway 203.0.113.1
        set device "wan1"
        set comment "default route"
    next
end
config log syslogd setting
    set status enable
    set server "10.0.0.9"
    set port 1514
end
`
)

// noSecret fails when a planted secret is left.
func noSecret(t *testing.T, what, text string) {
	t.Helper()
	if i := strings.Index(text, "SeCr"); i >= 0 {
		t.Errorf("%s shows a secret: …%s…", what, text[max(0, i-60):min(len(text), i+20)])
	}
}

// TestMaskSamples: no planted secret is left, and the lines that matter
// stay readable.
func TestMaskSamples(t *testing.T) {
	for _, x := range []struct {
		method, text string
		keep         []string
	}{
		{MikroTik, mtSample, []string{
			"# serial number = HC10000AAAA",
			`/interface ethernet set [ find default-name=ether1 ] comment="uplink to ISP" name=ether1-wan`,
			"/interface wireguard add listen-port=13231 name=wg1 private-key=[masked]",
			`preshared-key=[masked] public-key="Pub1`,
			`/interface wifi security add authentication-types=wpa2-psk,wpa3-psk name=sec1 passphrase=[masked]`,
			"configuration.mode=ap .ssid=Office name=wifi1 security.authentication-types=wpa2-psk .passphrase=[masked]",
			"ipsec-secret=[masked] name=l2tp1 password=[masked] use-ipsec=yes user=branch",
			`comment=[masked] peer=peer2 secret=[masked]`,
			`/ip firewall nat add action=dst-nat chain=dstnat comment="web server" dst-port=443 protocol=tcp to-addresses=192.168.1.10`,
			"new-routing-mark=isp2 passthrough=yes",
			"/ppp secret add name=bob password=[masked] profile=default-encryption",
			"/snmp community set [ find default=yes ] name=[masked]",
			"/system script add name=fetch source=[masked]",
			"on-event=[masked] start-time=03:00:00",
			"/system identity set name=core-1",
			`policy="local,ssh,read,!write,!password,!sensitive"`,
		}},
		{FortiGate, fgSample, []string{
			"#config-version=FGT60F-7.2.5",
			`    set hostname "fw-1"`,
			`    set admin-server-cert "Fortinet_Factory"`,
			"        set ip 203.0.113.2 255.255.255.0",
			"        set password ENC [masked]",
			"        set description [masked]",
			"        set name [masked]",
			"        set keylife 28800",
			"        set psksecret ENC [masked]",
			"        set private-key [masked]",
			`        set srcintf "lan" "dmz"`,
			"        set uuid 11111111-2222-3333-4444-555555555555",
			`        set name "lan to wan"`,
		}},
		{Cisco, ciSample, []string{
			"service password-encryption",
			"enable secret [masked]",
			"username admin privilege 15 [masked]",
			"aaa authentication login default group tacacs+ local",
			" certificate self-signed 01 [masked]",
			" key 1", "  key-string [masked]",
			" authentication pre-share", " hash md5",
			"crypto isakmp key [masked] address 198.51.100.7",
			" ip ospf authentication message-digest",
			" ip ospf message-digest-key [masked]",
			" description uplink to ISP",
			" ppp authentication chap pap callin",
			" neighbor 10.0.0.7 send-community both",
			"snmp-server community [masked] RO 10",
			"snmp-server host 10.0.0.9 [masked]",
			"snmp-server enable traps snmp authentication linkdown",
			"tacacs-server host 10.0.0.6 key [masked]",
			" key [masked]", "banner motd [masked]", "line vty 0 4", " login authentication default", "end",
		}},
	} {
		out, ok := Mask(x.method, x.text)
		if !ok {
			t.Fatalf("%s: not masked", x.method)
		}
		noSecret(t, x.method, out)
		for _, k := range x.keep {
			if !strings.Contains("\n"+out, k) {
				t.Errorf("%s lost %q", x.method, k)
			}
		}
		if t.Failed() {
			t.Logf("%s\n", out)
		}
		// also when the end is cut off anywhere (4 MB limit)
		for n := 1; n < len(x.text); n += 7 {
			if out, ok := Mask(x.method, x.text[:n]); ok {
				noSecret(t, x.method+" cut", out)
			}
		}
		// each line replaced, one at a time: what the new line shows of
		// the secret is only [masked]
		lines, hidden, ok := MaskedDiff(context.Background(), x.method, x.text, x.method, strings.ReplaceAll(x.text, "SeCr", "SeCrNEW"))
		if !ok || !hidden {
			t.Errorf("%s: changed secrets not reported (ok %v)", x.method, ok)
		}
		for _, l := range lines {
			if l.Op != ' ' {
				t.Errorf("%s: a changed secret shows as %c %s", x.method, l.Op, l.Text)
			}
		}
	}
}

// TestMaskedDiff: visible changes show, secrets stay hidden, a change of
// only a secret is reported as hidden.
func TestMaskedDiff(t *testing.T) {
	old := "/system identity set name=a\n/ppp secret add name=bob password=SeCr0001 profile=p\n/ip address add address=10.0.0.1/24 interface=ether1\n"
	text := func(a, b string) (string, bool) {
		t.Helper()
		ls, hidden, ok := MaskedDiff(context.Background(), MikroTik, a, MikroTik, b)
		if !ok {
			t.Fatal("not compared")
		}
		s, _ := DiffText(Context(ls, 0), 1<<16)
		noSecret(t, "comparison", s)
		return s, hidden
	}
	if s, hidden := text(old, strings.Replace(old, "name=a", "name=b", 1)); hidden || s != "- /system identity set name=a\n+ /system identity set name=b\n...\n" && s != "+ /system identity set name=b\n- /system identity set name=a\n...\n" {
		t.Fatalf("%v %q", hidden, s)
	}
	if s, hidden := text(old, strings.Replace(old, "SeCr0001", "SeCr0002", 1)); !hidden || s != "...\n" {
		t.Fatalf("%v %q", hidden, s)
	}
	// both at once on one line: shown, the password masked
	if s, hidden := text(old, strings.Replace(old, "bob password=SeCr0001", "eve password=SeCr0002", 1)); hidden || !strings.Contains(s, "+ /ppp secret add name=eve password=[masked] profile=p") {
		t.Fatalf("%v %q", hidden, s)
	}
	// a secret of the old version stands in a comment of the new one
	if s, _ := text(old, "/system identity set name=a\n/ip address add address=10.0.0.1/24 comment=\"was SeCr0001\" interface=ether1\n"); !strings.Contains(s, "+ [masked]") {
		t.Fatalf("%q", s)
	}
	// a secret that spans lines and changes only in its middle
	key := func(x string) string {
		return "config vpn certificate local\n edit \"a\"\n  set private-key \"-----BEGIN PRIVATE KEY-----\nAAAA\n" + x + "\nBBBB\n-----END PRIVATE KEY-----\"\n next\nend\n"
	}
	ls, hidden, ok := MaskedDiff(context.Background(), FortiGate, key("SeCr1"), FortiGate, key("SeCr2"))
	s, _ := DiffText(ls, 1<<16)
	if noSecret(t, "key", s); !ok || !hidden || strings.Contains(s, "AAAA") || strings.Contains(s, "+") {
		t.Fatalf("%v %v %q", hidden, ok, s)
	}
	// a voucher whose name is its password; a name found in another line
	if s, _ := text(old, old+"/ip hotspot user add name=SeCr77 password=SeCr77\n"); !strings.Contains(s, "+ [masked]") {
		t.Fatalf("%q", s)
	}
	// nothing is compared across methods, for own commands and for text
	// that does not look like its method
	for _, x := range [][4]string{{MikroTik, old, Cisco, ciSample}, {Command, old, Command, old}, {MikroTik, "password SeCr1", MikroTik, old}, {Cisco, old, Cisco, old}, {"", "x", "", "y"}, {"other", old, "other", old}} {
		if _, _, ok := MaskedDiff(context.Background(), x[0], x[1], x[2], x[3]); ok {
			t.Errorf("%s/%s compared", x[0], x[2])
		}
	}
	// versions stored before the method was recorded are recognised
	if _, _, ok := MaskedDiff(context.Background(), "", old, MikroTik, old); !ok {
		t.Error("an old version is not recognised")
	}
}

func TestDiffText(t *testing.T) {
	ls := []Line{{'+', "aaaa"}, {'~', ""}, {'-', "bbbb"}, {' ', "cccc"}}
	if s, cut := DiffText(ls, 100); cut || s != "+ aaaa\n...\n- bbbb\n  cccc\n" {
		t.Fatalf("%v %q", cut, s)
	}
	if s, cut := DiffText(ls, 17); !cut || s != "+ aaaa\n...\n" {
		t.Fatalf("%v %q", cut, s)
	}
	if s, cut := DiffText(ls, 3); !cut || s != "" {
		t.Fatalf("%v %q", cut, s)
	}
}

func TestMaskText(t *testing.T) {
	for _, s := range []string{"web server for ACME", "NAS (Synology) 5001", "Mail – Exchange", "rule 12, asked by Ana", ""} {
		if MaskText(s) != s {
			t.Errorf("%q hidden", s)
		}
	}
	for _, s := range []string{"pw: x", "Password=abc", "the PSK is abc", "lozinka abc", "Ab12!xyz99", "Kennwort abc", "see https://u:p@h/", "пароль abc", "密码 abc",
		"$1$abcd$efgh", "0123456789abcdef0123456789abcdef", "PIN 1234", "door code 77"} {
		if MaskText(s) != Masked {
			t.Errorf("%q shown", s)
		}
	}
}

// TestMaskEscapedText: RouterOS escapes other alphabets; the words are found
// all the same.
func TestMaskEscapedText(t *testing.T) {
	esc := func(s string) string {
		out := ""
		for _, b := range []byte(s) {
			if b < 0x80 {
				out += string(rune(b))
			} else {
				out += fmt.Sprintf("\\%02X", b)
			}
		}
		return out
	}
	for _, x := range []struct {
		comment string
		hidden  bool
	}{{"пароль sunshine", true}, {"Šifra: sunshine", true}, {"moja šifra sunshine", true}, {"密码 sunshine", true}, {"\xEF\xE0\xF0\xEE\xEB\xFC sunshine", true},
		{"главный офис", false}, {"Štampač u prizemlju", false}, {"dešifrovanje", false}} {
		out, ok := Mask(MikroTik, "/ip address add address=10.0.0.1/24 comment=\""+esc(x.comment)+"\" interface=ether1\n")
		if want := "comment=[masked] interface"; !ok || strings.Contains(out, want) != x.hidden || strings.Contains(out, "sunshine") {
			t.Errorf("%q: %s", x.comment, out)
		}
	}
	if MaskText("moja šifra sunshine") != Masked || MaskText("ŠIFRA x") != Masked {
		t.Error("šifra not found")
	}
}

// TestMaskURLs: of a URL only the scheme and the host are shown; the part
// taken out is not shown elsewhere either.
func TestMaskURLs(t *testing.T) {
	mt := func(l string) (string, string) { return MikroTik, "/system identity set name=a\n" + l + "\n" }
	fg := func(l string) (string, string) {
		return FortiGate, "config system external-resource\nedit \"a\"\n" + l + "\nnext\nend\n"
	}
	ci := func(l string) (string, string) { return Cisco, "hostname a\n" + l + "\nend\n" }
	for _, x := range []struct {
		form       func(string) (string, string)
		line, want string
	}{
		{mt, "/ip dns set servers=1.1.1.1 use-doh-server=https://dns.nextdns.io/SeCrab verify-doh-cert=yes", "servers=1.1.1.1 use-doh-server=https://dns.nextdns.io/[masked] verify-doh-cert=yes"},
		{mt, "/ip dns adlist add url=\"https://lists.example.com/\\?SeCr\"", "url=\"https://lists.example.com/[masked]\""},
		{mt, "/ip address add comment=\"see https://wiki.example.com/r/SeCr now\" address=10.0.0.1/24", "comment=\"see https://wiki.example.com/[masked] now\""},
		{mt, "/ip dns set use-doh-server=https://1.1.1.1/", "use-doh-server=https://1.1.1.1/"},
		{mt, "/ip dns set use-doh-server=https://SeCr@dns.example.com", "use-doh-server=[masked]"},
		{fg, "set resource \"https://feeds.example.com/SeCrtoken/list.txt\"", "set resource \"https://feeds.example.com/[masked]\""},
		{fg, "set comments \"from https://feeds.example.com/SeCr\"", "set comments \"from https://feeds.example.com/[masked]\""},
		{ci, " description see http://10.0.0.1/SeCr", " description see http://10.0.0.1/[masked]"},
	} {
		out, ok := Mask(x.form(x.line))
		if noSecret(t, x.line, out); !ok || !strings.Contains(out, x.want) {
			t.Errorf("%s:\n%s", x.line, out)
		}
	}
	if s := MaskText("docs https://a.example.com/x/y"); s != "docs https://a.example.com/[masked]" {
		t.Error(s)
	}
}

// TestMaskKnownSecrets: a secret of one line is hidden wherever another line
// shows it, whatever stands around it.
func TestMaskKnownSecrets(t *testing.T) {
	head := "/interface wifi security add name=s passphrase=Winter24\n/ppp secret add name=b password=\"Ab=1;c, d/9\"\n"
	for _, c := range []string{"Guest:Winter24", "Guest/Winter24", "Guest-Winter24", "Guest_Winter24", "[Winter24]", "Winter24|Guest", "xWinter24x", "wifi Winter24.", "is Ab=1;c, d/9 now"} {
		out, _ := Mask(MikroTik, head+"/ip address add comment=\""+c+"\" address=10.0.0.1/24\n/interface bridge add name=\""+c+"\"\n")
		if strings.Contains(out, "Winter24") || strings.Contains(out, "d/9") || strings.Count(out, "\n"+Masked) != 2 {
			t.Errorf("%s:\n%s", c, out)
		}
	}
	// a common word that is a password somewhere hides nothing else
	if out, _ := Mask(MikroTik, "/ppp secret add name=b password=internet\n/ip address add address=10.0.0.1/24 comment=\"internet uplink\"\n"); !strings.Contains(out, "comment=\"internet uplink\"") {
		t.Error(out)
	}
	// many secrets and many lines
	var b strings.Builder
	for i := range 40000 {
		fmt.Fprintf(&b, "/ppp secret add name=u%d password=samestart%d\n/ip address add address=10.0.0.1/24 comment=\"samestar %d\"\n", i, i, i)
	}
	b.WriteString("/ip address add address=10.0.0.1/24 comment=\"xsamestart39999\"\n")
	start := time.Now()
	out, _ := Mask(MikroTik, b.String())
	if d := time.Since(start); d > slower*20*time.Second || !strings.HasSuffix(out, "\n"+Masked+"\n") {
		t.Errorf("%s, …%s", d, out[len(out)-80:])
	}
}

// TestMaskUnknownForms: forms that name no secret with a word the masking
// looks for. Only what is known to be harmless is shown.
func TestMaskUnknownForms(t *testing.T) {
	for _, l := range []string{
		"interface Gi1/0/1\n mab request format attribute 2 7 SeCr", "interface Gi1/0/1\n cts manual\n  sap pmk SeCr mode-list gcm-encrypt", "interface Gi1/0/1\n sap pmk SeCr key x",
		"interface Cellular0\n lte sim authenticate 7 SeCr slot 0", "controller Cellular 0\n lte sim authenticate 7 SeCr slot 0",
		"interface Gi1\n ospfv3 encryption ipsec spi 1001 esp des SeCr1 sha1 SeCr2", "interface Gi1\n ipv6 ospf encryption ipsec spi 1001 esp des SeCr1 sha1 SeCr2", "interface Gi1\n ipv6 ospf 1 area 0 encryption SeCr",
		"ipv6 router ospf 1\n area 0 encryption ipsec spi 1001 esp des SeCr1 sha1 SeCr2", "ipv6 router ospf 1\n area 0 virtual-link 1.1.1.1 encryption ipsec spi 1 SeCr",
		"radius-server local\n user bob nthash 7 SeCr", "chat-script login \"ogin:\" bob \"ssword:\" SeCr",
		"event manager applet A\n action 1.1 cli command \"SeCr\"\n action 2.0 mail server \"bob:SeCr@smtp.example.com\" to \"a@b.c\"", "event manager applet A\n action 1.0 cli command \"username x secret SeCr\"",
		"call-home\n mail-server bob:SeCr@smtp.example.com priority 1", "ip ddns update method m\n HTTP\n  add http://members.example.com/nic/update.php?SeCr", "telephony-service\n after-hours override-code SeCr",
		"some-new-command SeCr", "interface Gi1\n some-new-command SeCr", "ip some-new-command SeCr", "ip route 0.0.0.0 0.0.0.0 \"SeCr\"", "ntp server 1.1.1.1 SeCr", "line vty 0 4\n login SeCr", "ip sla 1\n http raw SeCr",
	} {
		out, ok := Mask(Cisco, "hostname a\n"+l+"\nend\n")
		if noSecret(t, l, out); !ok || !strings.Contains(out, Masked) {
			t.Errorf("%s:\n%s", l, out)
		}
		// and a change of it is told
		if _, hidden, ok := MaskedDiff(context.Background(), Cisco, "hostname a\n"+l+"\nend\n", Cisco, "hostname a\n"+strings.ReplaceAll(l, "SeCr", "SeCrNEW")+"\nend\n"); !ok || !hidden {
			t.Errorf("%s: change not told", l)
		}
	}
	for _, l := range []string{
		"config switch-controller snmp-community\nedit 1\nset name \"SeCr\"\nnext\nend", "config switch-controller managed-switch\nedit \"S1\"\nconfig snmp-community\nedit 1\nset name \"SeCr\"\nnext\nend\nnext\nend",
		"config wireless-controller snmp\nconfig community\nedit 1\nset name \"SeCr\"\nnext\nend\nend", "config system snmp community\nedit \"SeCr\"\nnext\nend",
		"config router rip\nconfig interface\nedit \"port1\"\nset auth-string \"SeCr\"\nnext\nend\nend", "config router rip\nset auth-string SeCr\nend",
		"config switch-controller custom-command\nedit \"x\"\nset command \"SeCr\"\nnext\nend", "config web-proxy profile\nedit \"p\"\nconfig headers\nedit 1\nset name \"X-Auth\"\nset content \"SeCr\"\nnext\nend\nnext\nend",
		"config system modem\nset pin-init \"SeCr\"\nend", "config a\nset some-new-key \"SeCr\"\nend", "config a\nset some-new-key SeCr!x\nend", "config a\nset name \"bob:SeCr@h.example.com\"\nend", "config a\nset server \"a\" \"SeCr=x\"\nset other \"a\" \"SeCr\"\nend",
	} {
		if strings.Contains(l, "SeCr=x") {
			l = strings.ReplaceAll(l, "SeCr=x", "x")
		}
		out, ok := Mask(FortiGate, l+"\n")
		if noSecret(t, l, out); !ok || !strings.Contains(out, " "+Masked) {
			t.Errorf("%s:\n%s", l, out)
		}
		if _, hidden, ok := MaskedDiff(context.Background(), FortiGate, l+"\n", FortiGate, strings.ReplaceAll(l, "SeCr", "SeCrNEW")+"\n"); !ok || !hidden {
			t.Errorf("%s: change not told", l)
		}
	}
	for _, s := range []string{"bob:SeCr@smtp.example.com", "to bob:SeCr@10.0.0.1 now"} {
		if MaskText(s) != Masked {
			t.Errorf("%s shown", s)
		}
	}
	if s := "mail noc@example.com, 10:30"; MaskText(s) != s {
		t.Errorf("%s hidden", s)
	}
	if out, _ := Mask(MikroTik, "/ip proxy set parent=bob:SeCr@proxy.example.com\n"); strings.Contains(out, "SeCr") {
		t.Error(out)
	}
}

// TestMaskReadable: ordinary configurations without secrets stay as they are.
func TestMaskReadable(t *testing.T) {
	for method, text := range map[string]string{Cisco: ciOrdinary, FortiGate: fgOrdinary} {
		out, ok := Mask(method, text)
		if !ok {
			t.Fatal(method)
		}
		a, b := strings.Split(text, "\n"), strings.Split(out, "\n")
		if len(a) != len(b) {
			t.Fatalf("%s: %d lines, want %d", method, len(b), len(a))
		}
		for i := range a {
			if a[i] != b[i] {
				t.Errorf("%s: %q became %q", method, a[i], b[i])
			}
		}
	}
}

// TestMaskCiscoTexts: any command can open a text with ^C; its lines are no
// commands.
func TestMaskCiscoTexts(t *testing.T) {
	for _, open := range []string{"aaa authentication banner ^C", "aaa authentication fail-message ^C", "menu ops title ^C", "ip admission auth-proxy-banner http ^C", "crypto isakmp client configuration group VPN\n banner ^C", "banner motd ^C", "banner exec \x03"} {
		end := "^C"
		if strings.HasSuffix(open, "\x03") {
			end = "\x03"
		}
		out, ok := Mask(Cisco, "hostname a\n"+open+"\nhostname SeCr-door-4711\n spanning-tree mode SeCr\n"+end+"\nip routing\nend\n")
		if noSecret(t, open, out); !ok || !strings.HasSuffix(out, Masked+"\nip routing\nend\n") {
			t.Errorf("%q:\n%s", open, out)
		}
	}
	// opened and closed on one line
	if out, _ := Mask(Cisco, "hostname a\naaa authentication banner ^CSeCr^C\nip routing\nend\n"); !strings.Contains(out, "\n"+Masked+"\nip routing\n") || strings.Contains(out, "SeCr") {
		t.Error(out)
	}
	// never closed: nothing after it is shown
	if out, _ := Mask(Cisco, "hostname a\nmenu x title ^C\nhostname SeCr\nend\n"); out != "hostname a\n"+Masked+"\n" {
		t.Error(out)
	}
}

// TestMaskHugeLines: a line nobody writes costs no time and is replaced
// whole; a comparison ends with its request.
func TestMaskHugeLines(t *testing.T) {
	many := func(form string, n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, form, i)
		}
		return b.String()
	}
	for _, x := range []struct{ method, text string }{
		{MikroTik, "/system identity set name=a\n/ppp secret add" + many(" password=SeCr%d", 70000) + "\n"},
		{MikroTik, "/system identity set name=a\n/ppp secret add" + many(" password=SeCr%d", 300) + "\n"},
		{FortiGate, "config system global\nend\nset password" + many(" \"SeCr%d\"", 70000) + "\n"},
		{Cisco, "hostname a\nusername x" + many(" SeCr%d", 100000) + "\n"},
		{Cisco, "hostname a\nusername x" + many(" SeCr%d", 300) + "\n"},
	} {
		start := time.Now()
		out, ok := Mask(x.method, x.text)
		if d := time.Since(start); !ok || d > slower*3*time.Second || !strings.HasSuffix(out, "\n"+Masked+"\n") {
			t.Errorf("%s: %s, %.80s", x.method, d, out)
		}
	}
	long := "/system identity set name=a\n" + many("/ip firewall address-list add address=10.0.0.1 comment=\"x %d y\" list=l\n", 60000)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, _, ok := MaskedDiff(ctx, MikroTik, long, MikroTik, long+"/system identity set name=b\n"); ok {
		t.Error("compared although the request ended")
	}
	if d := time.Since(start); d > slower*time.Second {
		t.Errorf("went on for %s", d)
	}
}

// FuzzMask: whatever a device sends, masking does not fail, and a secret
// planted in a known place of the configuration is never shown, whatever
// surrounds it.
func FuzzMask(f *testing.F) {
	for _, s := range []string{mtSample, fgSample, ciSample} {
		for l := range strings.SplitSeq(s, "\n") {
			f.Add(l, l, uint8(3))
		}
	}
	f.Add("set x \"open", "\"", uint8(1))
	f.Add("a\\", "[]]\"\"]", uint8(0))
	forms := []struct{ method, head, line, tail string }{
		{MikroTik, "/system identity set name=a\n", `/ppp secret add name=b password=@ profile=c`, "\n/ip address add address=10.0.0.1/24\n"},
		{MikroTik, "/system identity set name=a\n", `/interface wifi security add passphrase="@ \"x" name=c`, "\n"},
		{FortiGate, "config system global\nend\n", "set psksecret ENC @", "\nend\n"},
		{FortiGate, "config system global\nend\n", `set passphrase "@"`, "\nend\n"},
		{Cisco, "hostname a\n", "snmp-server community @ RO", "\n!\nend\n"},
		{Cisco, "hostname a\n", " key-string 7 @", "\n!\nend\n"},
		{Cisco, "hostname a\n", " mab request format attribute 2 7 @", "\n!\nend\n"},
		{FortiGate, "config system global\nend\n", `set some-new-key "@"`, "\nend\n"},
	}
	f.Fuzz(func(t *testing.T, before, after string, n uint8) {
		const planted = "Zq7SeCrZq7"
		if strings.Contains(before+after, "SeCr") {
			before, after = strings.ReplaceAll(before, "SeCr", ""), strings.ReplaceAll(after, "SeCr", "")
		}
		x := forms[int(n)%len(forms)]
		// the surroundings may break the form of the lines around the
		// secret, but not its own line
		text := x.head + before + "\n" + strings.ReplaceAll(x.line, "@", planted) + "\n" + after + x.tail
		out, ok := Mask(x.method, text)
		if ok && strings.Contains(out, planted) {
			t.Fatalf("shown in\n%s\nfrom\n%s", out, text)
		}
		if lines, _, ok := MaskedDiff(context.Background(), x.method, x.head+x.tail, x.method, text); ok {
			for _, l := range lines {
				if strings.Contains(l.Text, planted) {
					t.Fatalf("shown in the comparison: %s", l.Text)
				}
			}
		}
		for _, m := range []string{MikroTik, FortiGate, Cisco} {
			maskConfig(context.Background(), m, before+"\n"+after)
		}
		MaskText(before)
	})
}

// TestMaskRandomOrder: the lines of the samples in any order (quotation
// marks open and close in the wrong places) still show no secret.
func TestMaskRandomOrder(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2)) // #nosec G404 -- a test
	for _, x := range []struct{ method, text, head string }{{MikroTik, mtSample, "/system identity set name=a\n"}, {FortiGate, fgSample, "config a\nend\n"}} {
		for range 300 {
			ls := strings.Split(x.text, "\n")
			r.Shuffle(len(ls), func(i, j int) { ls[i], ls[j] = ls[j], ls[i] })
			// lines that are only a piece of a secret mean nothing alone
			ls = append(ls[:0:0], ls...)
			keep := ls[:0]
			for _, l := range ls {
				if !strings.HasPrefix(l, "MIIFSeCr") && !strings.HasPrefix(l, "MIIDSeCr") && !strings.HasPrefix(l, "SeCr") && !strings.Contains(l, "set name \"SeCr") { // a name is a community only in its block
					keep = append(keep, l)
				}
			}
			if out, ok := Mask(x.method, x.head+strings.Join(keep, "\n")); ok {
				noSecret(t, x.method+" shuffled", out)
				if t.Failed() {
					return
				}
			}
		}
	}
}
