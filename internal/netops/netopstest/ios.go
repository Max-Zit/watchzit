package netopstest

import (
	"bufio"
	"fmt"
	"io"
	"maps"
	"sort"
	"strings"
	"testing"
	"time"
)

// IOS is a fake Cisco switch (its fields: see RouterOS).
type IOS struct {
	Server
	Ports     map[string]bool // port → shutdown (running configuration)
	Startup   map[string]bool
	Extra     string // more lines of both configurations
	Boot      time.Time
	From      string
	Privilege int
	Modified  bool   // asks to save before a restart although nothing differs
	ReloadAsk string // a question it asks instead of the usual ones
	CutPort   string
	Fires     time.Duration // the scheduled restart comes after this
	Stuck     bool
	NoSave    bool
	NoCancel  int // this many "reload cancel" do nothing
	Noise     bool
	Gateway   string
	Hijack    bool              // somebody cancels the restart while the port is chosen
	Taken     bool              // somebody schedules a restart after the first look
	Answers   map[string]string // these commands only print this (whole lines)
	IOSName   string

	pending   *time.Timer
	downUntil time.Time
}

// NewIOS starts one with the ports GigabitEthernet0/1 to 0/5; set changes it
// before that.
func NewIOS(t testing.TB, set ...func(*IOS)) *IOS {
	s := &IOS{Ports: map[string]bool{}, Boot: time.Now().Add(-1000 * time.Hour), From: "10.0.0.250", Privilege: 15, Fires: time.Hour,
		Extra: "ip default-gateway 10.0.0.254\n", IOSName: "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.0(2)SE11, RELEASE SOFTWARE (fc3)"}
	for i := 1; i <= 5; i++ {
		s.Ports[fmt.Sprintf("GigabitEthernet0/%d", i)] = false
	}
	s.Startup = maps.Clone(s.Ports)
	for _, f := range set {
		f(s)
	}
	s.start(t, s)
	return s
}

// Off tells whether a port is shut down, SavedOff whether it is in the
// startup configuration.
func (s *IOS) Off(port string) bool      { s.mu.Lock(); defer s.mu.Unlock(); return s.Ports[port] }
func (s *IOS) SavedOff(port string) bool { s.mu.Lock(); defer s.mu.Unlock(); return s.Startup[port] }

// With changes the device under its lock.
func (s *IOS) With(f func()) { s.mu.Lock(); defer s.mu.Unlock(); f() }

func (s *IOS) reachable() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !(s.CutPort != "" && s.Ports[s.CutPort]) && time.Now().After(s.downUntil)
}

func (s *IOS) config(ports map[string]bool) string {
	var b strings.Builder
	b.WriteString("!\nversion 15.0\nhostname SW1\n!\ncrypto pki certificate chain TP-self-signed-1\n certificate self-signed 01\n")
	names := make([]string, 0, len(ports))
	for n := range ports {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		b.WriteString("interface " + n + "\n switchport mode access\n")
		if ports[n] {
			b.WriteString(" shutdown\n")
		}
		b.WriteString("!\n")
	}
	b.WriteString("interface Vlan1\n ip address 10.0.0.2 255.255.255.0\n!\n" + s.Extra + "!\nend\n")
	return b.String()
}

func (s *IOS) running() string {
	c := strings.Replace(s.config(s.Ports), " certificate self-signed 01\n", " certificate self-signed 01\n  3082022B 30820194 A0030201\n  02020101\n  \tquit\n", 1)
	return "Building configuration...\n\nCurrent configuration : 1234 bytes\n!\n! Last configuration change at 10:00:00 UTC Tue Dec 1 2026\n" + c
}

func (s *IOS) startup() string {
	c := strings.Replace(s.config(s.Startup), " certificate self-signed 01\n", " certificate self-signed 01 nvram:IOS-Self-Sig#1.cer\n", 1)
	return "Using 1200 out of 65536 bytes\n!\n! Last configuration change at 09:00:00 UTC Tue Dec 1 2026\n" + c
}

func (s *IOS) exec(_, cmd string, ch io.ReadWriter) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cmd == "show running-config" {
		_, _ = io.WriteString(ch, strings.ReplaceAll(s.running(), "\n", "\r\n"))
		return
	}
	s.cmds = append(s.cmds, "exec: "+cmd)
	_, _ = io.WriteString(ch, "Line has invalid autocommand\r\n")
}

func (s *IOS) restart() {
	s.pending = nil
	s.Ports = maps.Clone(s.Startup)
	s.Boot, s.downUntil = time.Now(), time.Now().Add(100*time.Millisecond)
	go s.hangUp()
}

func uptime(d time.Duration) string {
	h := int(d.Hours())
	return fmt.Sprintf("%d weeks, %d days, %d hours, %d minutes", h/168, h/24%7, h%24, int(d.Minutes())%60)
}

func (s *IOS) shell(user string, ch io.ReadWriter) {
	in := bufio.NewReader(ch)
	mark := "#"
	s.mu.Lock()
	if s.Privilege < 15 {
		mark = ">"
	}
	s.mu.Unlock()
	mode, port := "", ""
	put := func(t string) { _, _ = io.WriteString(ch, strings.ReplaceAll(t, "\n", "\r\n")) }
	put("\nAuthorized users only: ask 10.0.0.9#\n\nSW1" + mark)
	for {
		l, err := in.ReadString('\n')
		if err != nil {
			return
		}
		l = strings.TrimSpace(l)
		put(l + "\n")
		s.note(l)
		s.mu.Lock()
		out, ok, ask := "", true, false
		said, fixed := s.Answers[l]
		switch {
		case fixed:
			out = said
		case mode == "" && l == "terminal length 0":
		case mode == "" && l == "show version":
			out = s.IOSName + "\nROM: Bootstrap\n\nSW1 uptime is " + uptime(time.Since(s.Boot)) + "\nSystem returned to ROM by power-on\n"
		case mode == "" && strings.HasPrefix(l, "show ip route | include "):
			if s.Gateway != "" {
				out = "Gateway of last resort is " + s.Gateway + " to network 0.0.0.0\n"
			}
		case mode == "" && l == "show reload" || mode == "(config-if)" && l == "do show reload":
			if s.pending != nil {
				out = "Reload scheduled for 10:20:30 UTC Tue Dec 22 2026 (in 9 minutes and 58 seconds) by " + user + " on vty0 (10.0.0.250)\nReload reason: Reload Command\n"
			} else {
				out = "No reload is scheduled.\n"
			}
		case mode == "" && l == "show running-config":
			out = s.running()
		case mode == "" && l == "show startup-config":
			out = s.startup()
		case mode == "" && l == "show users":
			if s.Taken {
				s.pending = time.AfterFunc(time.Hour, func() {})
			}
			out = "    Line       User       Host(s)              Idle       Location\n   1 vty 0     other      idle                 00:10:00 192.0.2.77\n*  2 vty 1     " + user + "     idle                 00:00:00 " + s.From + "\n\n  Interface    User               Mode         Idle     Peer Address\n"
		case mode == "" && strings.HasPrefix(l, "show running-config interface "):
			n := strings.TrimPrefix(l, "show running-config interface ")
			off, known := s.Ports[n]
			if !known {
				out = "                                                 ^\n% Invalid input detected at '^' marker.\n\n"
				break
			}
			out = "Building configuration...\n\nCurrent configuration : 60 bytes\n!\ninterface " + n + "\n switchport mode access\n"
			if off {
				out += " shutdown\n"
			}
			out += "end\n\n"
		case mode == "" && (l == "reload in 10" || l == "reload"):
			ask = true
		case mode == "" && l == "reload cancel":
			if s.NoCancel > 0 {
				s.NoCancel--
			} else if s.pending != nil {
				s.pending.Stop()
				s.pending = nil
				if s.Noise {
					time.AfterFunc(20*time.Millisecond, func() { put("\n\n***\n*** --- SHUTDOWN ABORTED ---\n***\n\nSW1#") })
				}
			}
		case mode == "" && l == "write memory":
			if s.NoSave {
				out = "startup-config file open failed (Device or resource busy)\n"
			} else {
				s.Startup = maps.Clone(s.Ports)
				out = "Building configuration...\n[OK]\n"
			}
		case mode == "" && l == "configure terminal":
			mode = "(config)"
			out = "Enter configuration commands, one per line.  End with CNTL/Z.\n"
		case mode == "(config)" && strings.HasPrefix(l, "interface "):
			port = strings.TrimPrefix(l, "interface ")
			mode = "(config-if)"
			if s.Hijack && s.pending != nil {
				s.pending.Stop()
				s.pending = nil
			}
		case mode == "(config-if)" && (l == "shutdown" || l == "no shutdown"):
			if _, known := s.Ports[port]; known && !s.Stuck {
				s.Ports[port] = l == "shutdown"
			}
			if s.CutPort != "" && s.Ports[s.CutPort] {
				go s.hangUp()
			}
		case mode != "" && l == "end":
			mode = ""
		default:
			ok = false
		}
		mod, question := s.Modified, s.ReloadAsk
		s.mu.Unlock()
		if !ok {
			out = "                 ^\n% Invalid input detected at '^' marker.\n\n"
		}
		if ask {
			if question != "" {
				put(question)
				_, _ = in.ReadString('\n')
				return
			}
			if mod {
				put("\nSystem configuration has been modified. Save? [yes/no]: ")
				a, _ := in.ReadString('\n')
				s.note("(save?) " + strings.TrimSpace(a))
				put(a)
			}
			put("Proceed with reload? [confirm]")
			a, err := in.ReadString('\n')
			if err != nil || strings.TrimSpace(a) != "" {
				return
			}
			s.note("(confirm)")
			s.mu.Lock()
			if l == "reload" {
				s.restart()
				s.mu.Unlock()
				return
			}
			s.pending = time.AfterFunc(s.Fires, func() { s.mu.Lock(); defer s.mu.Unlock(); s.restart() })
			s.mu.Unlock()
			put("\n")
		}
		put(out + "SW1" + mode + mark)
	}
}
