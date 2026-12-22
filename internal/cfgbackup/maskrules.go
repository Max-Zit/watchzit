package cfgbackup

import (
	"regexp"
	"strings"
)

// What may be shown of a Cisco or FortiGate configuration without a rule of
// its own: only forms known to hold no secret. Everything else is hidden,
// so a command nobody thought of hides a change instead of a password
// getting out. A command belongs here only when no form of it takes a
// secret; those that do are named deep enough to leave that form out.

// ciForms compiles commands (with their "no" and "default" forms) followed
// by plain words. Quotation marks, @, = and other signs are never plain.
func ciForms(l ...string) *regexp.Regexp {
	return regexp.MustCompile(`^(?:no |default )?(?:` + strings.Join(l, "|") + `)(?: [\w./:,+*()<>{}&%\[\]-]+)*$`)
}

var (
	ciGlobal = ciForms(
		`version`, `service`, `boot-start-marker`, `boot-end-marker`, `boot system`, `end`, `exit`, `aaa new-model`, `aaa session-id`,
		`aaa group server (?:radius|tacacs\+)`, `clock (?:timezone|summer-time)`, `platform`, `diagnostic`, `memory`, `process`, `system mtu`, `sdm prefer`, `switch \d+`, `stack-power`,
		`redundancy`, `transceiver type all`, `license (?:udi|boot|accept)`, `hw-module`, `power`,
		`logging(?: host)? [\d.]+`, `logging (?:buffered|console|monitor|trap|facility|source-interface|synchronous|on|count|rate-limit|userinfo|event|history|persistent)`,
		`ip (?:routing|cef|classless|subnet-zero|name-server|domain[ -](?:name|lookup|list)|default-gateway|default-network|route|forward-protocol|multicast-routing|bgp-community new-format)`,
		`ip (?:source-route|gratuitous-arps|bootp server|finger|vrf|prefix-list|as-path access-list|community-list|access-list|pim|igmp|mroute|local policy|nat|icmp|options|device tracking)`,
		`ip dhcp (?:excluded-address|pool|snooping|relay|binding|conflict|bootp|use|smart-relay)`, `ip arp (?:inspection|proxy|gratuitous)`, `ip verify`,
		`ip http (?:server|secure-server|access-class|max-connections|timeout-policy|port|secure-port|path|secure-active-session-modules|active-session-modules)`,
		`ip ssh (?:version|time-out|authentication-retries|source-interface|logging|maxstartups|dh)`, `ip scp server enable`, `ip telnet source-interface`,
		`ip (?:tftp|ftp|tacacs|radius) source-interface`, `ip flow-(?:export|cache|top-talkers)`, `ip sla(?: (?:schedule|responder|reaction-configuration|enable))?`, `ip tcp`,
		`ipv6 (?:unicast-routing|cef|route|access-list|prefix-list|multicast-routing|router|dhcp pool|nd|neighbor|source-route)`,
		`access-list`, `vlan`, `vtp (?:mode|domain|version|pruning|interface)`, `spanning-tree`, `interface`, `router (?:bgp|ospf|ospfv3|eigrp|rip|isis|static)`, `route-map`, `class-map`, `policy-map`,
		`line (?:con|aux|vty|tty)`, `ntp (?:server|peer) \S+(?: (?:prefer|iburst|burst|source \S+|(?:version|minpoll|maxpoll) \d+))*$`, `ntp (?:source|update-calendar|logging|master|max-associations|access-group|clock-period)`,
		`snmp-server (?:enable traps|ifindex|trap-source|source-interface|view|group|queue-length|trap-timeout|tftp-server-list|system-shutdown|packetsize)`, `snmp ifmib`,
		`crypto (?:isakmp (?:policy|profile|keepalive|nat|invalid-spi-recovery|enable)|ipsec (?:transform-set|profile|security-association|df-bit|fragmentation)|map|dynamic-map|ikev2 (?:proposal|policy|profile|dpd|nat|enable)|pki trustpoint)`,
		`lldp`, `cdp`, `udld`, `errdisable`, `port-channel load-balance`, `lacp`, `mac(?: |-)address-table`, `vrf definition`, `track`, `radius server`, `tacacs server`,
		`radius-server (?:attribute|timeout|retransmit|dead-criteria|deadtime|vsa|source-ports)`, `tacacs-server (?:timeout|directed-request)`, `archive`, `monitor session`, `mls`, `qos`, `auto qos`,
		`dot1x (?:system-auth-control|critical)`, `object-group`, `time-range`, `flow (?:record|exporter|monitor)`, `flow-sampler-map`, `sampler`, `multilink`, `arp`, `bridge`, `zone`, `zone-pair`, `control-plane`,
		`standby`, `device-tracking`, `vlan internal allocation policy`, `scheduler`, `buffers`, `mpls (?:ip|label|traffic-eng)`, `nat`, `parser`, `file prompt`, `configuration mode exclusive`, `global`)

	// what a block may hold, by the line that opens it
	ciBlocks = []struct{ top, form *regexp.Regexp }{
		{regexp.MustCompile(`^interface `), ciForms(
			`ip (?:address|helper-address|nat|access-group|mtu|tcp|route-cache|proxy-arp|local-proxy-arp|redirects|unreachables|verify|policy|vrf|unnumbered|pim|igmp|flow|nbar|virtual-reassembly|inspect|summary-address|hello-interval|hold-time|bandwidth-percent|split-horizon|directed-broadcast|mask-reply|accounting|cef|load-sharing|bandwidth)`,
			`ip dhcp (?:snooping|relay|client)`, `ip arp inspection`, `ip ospf (?:\d+|cost|network|priority|hello-interval|dead-interval|retransmit-interval|transmit-delay|mtu-ignore|bfd|shutdown)`,
			`ip nhrp (?:network-id|map|nhs|holdtime|redirect|shortcut|registration)`, `ip rip (?:send|receive)`,
			`ipv6 (?:address|enable|nd|traffic-filter|dhcp|mtu|unnumbered|verify|redirects|unreachables|eigrp)`, `ipv6 ospf (?:\d+ area \S+|cost|network|priority|hello-interval|dead-interval|mtu-ignore)$`,
			`switchport`, `spanning-tree`, `channel-group`, `channel-protocol`, `speed`, `duplex`, `shutdown`, `mtu`, `bandwidth`, `delay`, `load-interval`, `negotiation`, `media-type`, `encapsulation`,
			`vrf forwarding`, `standby(?: \d+)? (?:ip|ipv6|priority|preempt|timers|track|version|delay|mac-address|follow)`, `vrrp \d+ (?:ip|priority|preempt|timers|track|shutdown)`, `glbp \d+ (?:ip|priority|preempt|timers|weighting|load-balancing)`,
			`service-policy`, `storm-control`, `power inline`, `mls`, `auto qos`, `trust`, `srr-queue`, `priority-queue`, `queue-set`, `cdp`, `lldp`, `udld`, `keepalive`, `carrier-delay`, `hold-queue`, `fair-queue`, `tx-ring-limit`,
			`tunnel (?:source|destination|mode|protection ipsec profile|path-mtu-discovery|vrf|checksum|tos|ttl|bandwidth)`, `crypto map`, `ppp (?:multilink|ipcp|mtu|lcp|link)`, `pppoe`, `pppoe-client`, `peer default ip address`,
			`dialer (?:pool|pool-member|idle-timeout|persistent|down-with-vInterface|load-threshold)`, `dialer-group`, `dot1x (?:pae|timeout|max-req|max-reauth-req|port-control)`, `mab(?: eap)?$`,
			`snmp trap`, `source template`, `logging event`, `zone-member security`, `bfd`, `mpls ip`, `service instance`, `bridge-domain`, `bridge-group`, `device-tracking`, `flowcontrol`, `macro`, `hardware`, `fhrp`, `arp`, `transceiver`, `mdix`, `lacp`, `link`, `interface`, `exit`)},
		{regexp.MustCompile(`^(?:ipv6 )?router `), ciForms(
			`network`, `neighbor \S+ (?:remote-as|update-source|next-hop-self|next-hop-unchanged|route-map|prefix-list|activate|soft-reconfiguration|ebgp-multihop|peer-group|timers|weight|default-originate|filter-list|distribute-list|maximum-prefix|route-reflector-client|fall-over|allowas-in|as-override|local-as|shutdown|version|remove-private-as|advertisement-interval|inherit|capability|ttl-security)`,
			`neighbor \S+ peer-group`, `redistribute`, `router-id`, `eigrp (?:router-id|stub|log-neighbor-changes|log-neighbor-warnings)`, `bgp`, `passive-interface`, `area \S+ (?:stub|nssa|range|default-cost|filter-list)`, `area \S+ virtual-link \S+$`,
			`default-information`, `default-metric`, `distance`, `maximum-paths`, `auto-summary`, `synchronization`, `address-family`, `exit-address-family`, `version`, `timers`, `auto-cost`, `log-adjacency-changes`, `summary-address`, `aggregate-address`,
			`distribute-list`, `offset-list`, `variance`, `metric`, `metric-style`, `traffic-share`, `af-interface`, `exit-af-interface`, `topology base`, `exit-af-topology`, `nsf`, `is-type`, `net`, `ispf`, `max-metric`, `capability`, `prefix-suppression`, `summary-prefix`, `bfd`, `shutdown`, `exit`)},
		{regexp.MustCompile(`^line `), ciForms(`exec-timeout`, `logging synchronous`, `login(?: local)?$`, `transport (?:input|output|preferred)`, `access-class`, `ipv6 access-class`, `privilege level`, `stopbits`, `speed`, `databits`, `parity`, `length`, `width`,
			`session-timeout`, `session-limit`, `absolute-timeout`, `exec`, `history`, `flowcontrol`, `monitor`, `rotary`, `notify`, `exit`)},
		{regexp.MustCompile(`^vlan `), ciForms(`state`, `mode`, `mtu`, `private-vlan`, `remote-span`, `shutdown`, `exit`)},
		{regexp.MustCompile(`^ip(?:v6)? dhcp pool `), ciForms(`network`, `default-router`, `dns-server`, `domain-name`, `lease`, `option \d+ ip`, `host`, `hardware-address`, `client-identifier`, `client-name`, `netbios-name-server`, `netbios-node-type`, `next-server`, `bootfile`, `import all`, `vrf`, `class`, `address`, `prefix-delegation`, `exit`)},
		{regexp.MustCompile(`^(?:ip|ipv6) access-list |^object-group `), ciForms(`(?:\d+ |sequence \d+ )?(?:permit|deny|evaluate)`, `host`, `range`, `group-object`, `(?:tcp|udp|tcp-udp|icmp|ip|esp|ahp|gre|ospf|eigrp|pim)`, `[\d.]+ [\d.]+$`, `[\d.]+ /\d+$`, `any$`, `exit`)},
		{regexp.MustCompile(`^route-map `), ciForms(`match`, `continue`, `set (?:ip|ipv6|metric|metric-type|local-preference|as-path|weight|tag|origin|interface|vrf|default|level|dampening|comm-list)`, `exit`)},
		{regexp.MustCompile(`^class-map `), ciForms(`match`, `exit`)},
		{regexp.MustCompile(`^policy-map `), ciForms(`class`, `priority`, `bandwidth`, `police`, `shape`, `set (?:dscp|ip|cos|precedence|mpls|qos-group|discard-class|cos-inner)`, `queue-limit`, `queue-buffers`, `random-detect`, `fair-queue`, `service-policy`, `inspect`, `drop`, `pass`, `trust`, `conform-action`, `exceed-action`, `violate-action`, `exit`)},
		{regexp.MustCompile(`^crypto (?:isakmp (?:policy|profile)|ipsec (?:transform-set|profile)|map|dynamic-map|ikev2 (?:proposal|policy|profile)) `), ciForms(`encr(?:yption)? (?:aes|3des|des)[\w-]*`, `hash`, `group`, `lifetime`, `integrity`, `prf`, `mode`, `proposal`,
			`set (?:transform-set|peer|pfs|security-association|ikev2-profile|isakmp-profile|nat|reverse-route|df-bit)`, `match (?:identity|address|fvrf|certificate|vrf)`, `identity local`, `dpd`, `keepalive`, `virtual-template`, `reverse-route`, `local-address`, `qos pre-classify`, `vrf`, `nat`, `exit`)},
		{regexp.MustCompile(`^crypto (?:ikev2 )?keyring `), ciForms(`peer`, `address [\da-fA-F.:/]+(?: [\d.]+)?$`, `identity (?:address|fqdn)`, `local-address`, `exit`)},
		{regexp.MustCompile(`^crypto pki trustpoint `), ciForms(`enrollment (?:selfsigned|terminal|mode|retry|url)`, `revocation-check`, `usage`, `fqdn`, `ip-address`, `serial-number`, `auto-enroll`, `source interface`, `vrf`, `hash`, `exit`)},
		{regexp.MustCompile(`^(?:vrf definition|ip vrf) `), ciForms(`rd`, `route-target`, `address-family`, `exit-address-family`, `import`, `export`, `maximum routes`, `exit`)},
		{regexp.MustCompile(`^(?:radius|tacacs) server `), ciForms(`address ipv[46] \S+(?: (?:auth-port|acct-port) \d+)*$`, `timeout`, `retransmit`, `single-connection`, `port`, `exit`)},
		{regexp.MustCompile(`^aaa group server `), ciForms(`server name`, `server [\d.]+(?: (?:auth-port|acct-port) \d+)*$`, `ip vrf forwarding`, `ip (?:radius|tacacs) source-interface`, `deadtime`, `load-balance`, `exit`)},
		{regexp.MustCompile(`^archive$`), ciForms(`path`, `maximum`, `write-memory`, `time-period`, `log config`, `logging`, `hidekeys`, `notify syslog`, `exit`)},
		{regexp.MustCompile(`^ip sla \d`), ciForms(`icmp-echo`, `icmp-jitter`, `udp-jitter`, `udp-echo`, `tcp-connect`, `path-echo`, `frequency`, `timeout`, `threshold`, `tos`, `vrf`, `request-data-size`, `history`, `exit`)},
		{regexp.MustCompile(`^track `), ciForms(`delay`, `object`, `threshold`, `exit`)},
		{regexp.MustCompile(`^(?:flow |sampler )`), ciForms(`match`, `collect`, `destination`, `source`, `transport`, `export-protocol`, `exporter`, `record`, `cache`, `template`, `option`, `mode`, `ttl`, `dscp`, `statistics`, `exit`)},
		{regexp.MustCompile(`^time-range `), ciForms(`periodic`, `absolute`, `exit`)},
		{regexp.MustCompile(`^redundancy$`), ciForms(`mode`, `main-cpu`, `auto-sync`, `exit`)},
		{regexp.MustCompile(`^key chain `), ciForms(`accept-lifetime`, `send-lifetime`, `cryptographic-algorithm`, `exit`)},
		{regexp.MustCompile(`^(?:zone|zone-pair) `), ciForms(`service-policy type inspect`, `exit`)},
		{regexp.MustCompile(`^spanning-tree mst configuration$`), ciForms(`name`, `revision`, `instance`, `exit`)},
		{regexp.MustCompile(`^control-plane`), ciForms(`service-policy`, `exit`)},
	}

	// what may stand before a word that names a secret (key, password, …)
	reCiKeep = regexp.MustCompile(`^(?:no )?(?:` + strings.Join([]string{
		``, `enable`, `vtp`, `snmp-server`, `isis`, `ntp(?: (?:server|peer) \S+(?: version \d)?(?: prefer)?)?`, `neighbor \S+`, `ip(?:v6)? ospf`, `area \S+(?: virtual-link \S+)?`,
		`ip (?:ftp|rip|nhrp|http client)`, `(?:standby|vrrp|glbp)(?: \d+)?`, `radius-server(?: host \S+(?: (?:auth-port|acct-port|timeout|retransmit) \d+)*)?`,
		`tacacs-server(?: host \S+(?: (?:port|timeout) \d+)*)?`, `ppp chap`, `ppp pap sent-username \S+`, `client \S+(?: vrf \S+)?`, `server-private \S+(?: (?:auth-port|acct-port|timeout|retransmit|port) \d+)*`,
		`security wpa`, `tunnel`, `encryption`, `crypto isakmp`, `match`, `set`}, "|") + `)$`)
)

// ciKnown tells whether a line is a known command without a secret: top is
// the line at the margin that opened the block ("" for a line there).
func ciKnown(t, top string) bool {
	if top == "" {
		return ciGlobal.MatchString(t)
	}
	for _, b := range ciBlocks {
		if b.top.MatchString(top) {
			return b.form.MatchString(t)
		}
	}
	return false
}

// ---- FortiGate

var (
	// an unquoted value: a number, an address, an option FortiOS knows
	fgPlain = regexp.MustCompile(`^[A-Za-z0-9._:/+*,-]+$`)

	// a quoted value that is only a URL with its path taken out
	fgURL = regexp.MustCompile(`^"[A-Za-z][A-Za-z0-9+.-]*://[A-Za-z0-9.:\[\]-]+(?:/|/` + regexp.QuoteMeta(Masked) + `)?"$`)

	// keys whose quoted value names a thing of the configuration
	fgHarmless = regexp.MustCompile(`^(?:` + strings.Join([]string{
		`hostname`, `alias`, `name`, `comments?`, `description`, `location`, `label`, `caption`, `vdom`, `vrf`, `type`, `timezone`, `language`, `country`, `status`,
		// interfaces and zones
		`interface`, `interfaces`, `(?:src|dst|ext|mapped)intf`, `intf`, `device`, `member`, `members`, `associated-interface`, `source-interface`, `outgoing-interface`, `update-source`, `hbdev`, `session-sync-dev`, `monitor`, `pingserver-monitor-interface`,
		`fortilink`, `zone`, `priority-members`, `priority-zone`, `virtual-switch`, `physical-switch`, `aggregate`, `redundant-interface`, `vlan`, `native-vlan`, `allowed-vlans`, `untagged-vlans`, `ip-managed-by-fortiipam`,
		// addresses, services, schedules
		`(?:src|dst)addr6?`, `(?:src|dst)addr-negate`, `internet-service(?:6)?(?:-src)?-(?:name|group|custom)`, `address[46]?`, `source-address6?`, `addrgrp`, `exclude-member`, `fqdn`, `wildcard-fqdn`, `subnet`, `subnet-name`, `start-ip`, `end-ip`, `extip`, `extaddr`, `mappedip`, `mapped-addr`,
		`service`, `services`, `custom-service`, `schedule`, `start`, `end`, `day`, `poolname6?`, `category`, `protocol`, `src`, `dst`, `(?:src|dst)-name`, `(?:src|dst)-subnet`, `gateway`, `gwy`, `remote-gw`, `local-gw`, `router-id`,
		`tunnel-ip-pools`, `tunnel-ipv6-pools`, `ip-pools`, `split-tunneling-routing-address`, `split-include`, `ipv4-split-include`, `dns-suffix`, `domain`, `primary`, `secondary`, `server`, `server-ip`, `source-ip`, `ntp-server`, `dhcp-relay-ip`, `dns-server\d?`, `wins-server\d?`, `default-gateway`, `filename`,
		// profiles and groups
		`groups`, `users`, `group`, `group-name`, `accprofile`, `profile`, `utm-status`, `(?:av|webfilter|dnsfilter|emailfilter|spamfilter|dlp|file-filter|voip|waf|icap|cifs|videofilter|ssh-filter|web-proxy|wanopt|wtp|sctp-filter|casb|virtual-patch|ztna|switch|port-security|security|lldp|qos|server-cert)-(?:profile|policy)`,
		`ips-sensor`, `application-list`, `ssl-ssh-profile`, `profile-group`, `profile-protocol-options`, `traffic-shaper(?:-reverse)?`, `per-ip-shaper`, `shaper`, `traffic-class`, `(?:default-)?portal`, `realm`, `replacemsg-group`, `ssid`, `vaps?`, `vap\d`, `vap-all`, `health-check`, `sla`, `internet-service-id`,
		`phase1name`, `phase1`, `proposal`, `ike-version`, `route-map(?:-in|-out)?6?`, `prefix-list(?:-in|-out)?6?`, `distribute-list(?:-in|-out)?6?`, `access-list`, `aspath-filter-list(?:-in|-out)?`, `match-ip-address`, `match-interface`,
		// certificates by their name
		`(?:admin-server|server|auth|user|local|ca|ssl|https|wifi|wifi-ca|client)-cert(?:ificate)?`, `certificate`, `caname`, `untrusted-caname`, `servercert`, `ssl-certificate`,
		`serial(?:-number)?`, `sn`, `model`, `platform`, `os`, `cnid`, `dn`}, "|") + `)$`)
)
