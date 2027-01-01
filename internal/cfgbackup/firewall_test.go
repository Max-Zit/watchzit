package cfgbackup

import (
	"context"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func firewallConf(root, host, at string) string {
	return "<?xml version=\"1.0\"?>\n<" + root + ">\n\t<version>23.3</version>\n\t<system>\n\t\t<hostname>" + host + "</hostname>\n\t\t<descr><![CDATA[two  spaces at the end  \n</" +
		"pfsense_x> & more]]></descr>\n\t</system>\n\t<package><revision>7</revision></package>\n\t<revision>\n\t\t<time>" + at + "</time>\n\t\t<description><![CDATA[admin@10.0.0.5: saved]]></description>\n\t</revision>\n</" + root + ">\n"
}

// TestFirewall: the file of pfSense and OPNsense is stored as it stands; what
// is no configuration is an error, one without its end is incomplete.
func TestFirewall(t *testing.T) {
	menu := "\n*** Welcome to pfSense ***\n 0) Logout (SSH only)   9) pfTop\n 8) Shell\n\nEnter an option: "
	for _, m := range []string{PfSense, OPNsense} {
		path, conf := map[string]string{PfSense: "/cf/conf/config.xml", OPNsense: "/conf/config.xml"}[m], firewallConf(m, "fw", "1767225600")
		for _, c := range []struct {
			name, out, msg string
			status         uint32
			text           string // "" = an error
			whole          bool
			err            error
		}{
			{"whole", conf, "", 0, conf, true, nil},
			{"with messages", "Last login: today\n" + conf + "bye\n", "a warning\n", 0, conf, true, nil},
			{"cut", conf[:200], "", 0, conf[:200] + "\n", false, nil},
			{"menu", menu, "", 0, "", false, errFirewallMenu},
			{"nothing", "", "", 0, "", false, errFirewallMenu},
			{"refused", "", "cat: " + path + ": Permission denied\n", 1, "", false, errFirewallRead},
			{"another device", "", "cat: " + path + ": No such file or directory\n", 1, "", false, errFirewallFile},
		} {
			tg := device(t, func(cmd string, ch ssh.Channel) uint32 {
				if cmd != "cat "+path {
					t.Errorf("command %q", cmd)
				}
				_, _ = ch.Stderr().Write([]byte(c.msg))
				_, _ = ch.Write([]byte(c.out))
				return c.status
			})
			tg.Method = m
			r, err := Fetch(context.Background(), tg)
			if c.text == "" {
				if err != c.err {
					t.Errorf("%s, %s: %v", m, c.name, err)
				}
				continue
			}
			if err != nil || r.Text != c.text || r.Incomplete == c.whole || CutShort(m, r, "") == c.whole || Complete(m, r.Text) != c.whole {
				t.Errorf("%s, %s: %+v %v", m, c.name, r, err)
			}
		}
	}
	if MaskMethod(PfSense, firewallConf(PfSense, "fw", "1")) != "" {
		t.Error("the API would show a configuration it cannot mask")
	}
}

// TestFirewallMenuWithoutEnd: a menu that is printed again and again ends
// with the size limit.
func TestFirewallMenuWithoutEnd(t *testing.T) {
	tg := device(t, func(_ string, ch ssh.Channel) uint32 {
		b := []byte(strings.Repeat(" 8) Shell\nEnter an option: ", 1000))
		for {
			if _, err := ch.Write(b); err != nil {
				return 0
			}
		}
	})
	tg.Method = PfSense
	if _, err := Fetch(context.Background(), tg); err != errFirewallMenu {
		t.Fatal(err)
	}
}

func TestFingerprint(t *testing.T) {
	a, b := firewallConf(PfSense, "fw", "1"), firewallConf(PfSense, "fw", "2")
	if Fingerprint(PfSense, a) != Fingerprint(PfSense, b) {
		t.Error("a save that changed nothing counts as a change")
	}
	if Fingerprint(Command, a) == Fingerprint(Command, b) {
		t.Error("an own command is compared as it stands")
	}
	for _, c := range []string{firewallConf(PfSense, "fw2", "1"), strings.Replace(a, "<revision>7", "<revision>8", 1), a[:len(a)-20], strings.Replace(a, "two", "three", 1)} {
		if Fingerprint(PfSense, a) == Fingerprint(PfSense, c) {
			t.Errorf("a change is not seen: %q", c)
		}
	}
	if got := withoutRevision(a); strings.Contains(got, "admin@") || !strings.Contains(got, "<revision>7</revision>") || !strings.HasSuffix(got, "</pfsense>\n") {
		t.Errorf("%q", got)
	}
}
