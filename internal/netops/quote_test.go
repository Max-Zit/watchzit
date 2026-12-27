package netops

import (
	"strings"
	"testing"
	"time"
)

// mtUnquote reads one RouterOS string as the router does; ok is false when
// the string ends early, does not end, or something would be evaluated.
func mtUnquote(q string) (string, bool) {
	if len(q) < 2 || q[0] != '"' {
		return "", false
	}
	var b strings.Builder
	for i := 1; i < len(q); i++ {
		switch q[i] {
		case '"':
			return b.String(), i == len(q)-1
		case '$':
			return "", false
		case '\\':
			if i++; i >= len(q) || !strings.ContainsRune(`"\$?`, rune(q[i])) {
				return "", false
			}
		}
		b.WriteByte(q[i])
	}
	return "", false
}

func FuzzMTQuote(f *testing.F) {
	for _, s := range []string{"ether5", `a"; /system reset-configuration; "`, `$[/system reboot]`, `\`, `\"`, `x\`, "a\nb", "é", "?"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		q, err := mtQuote(s)
		if err != nil {
			if ValidPort(MikroTik, s) {
				t.Fatalf("a valid port cannot be quoted: %q", s)
			}
			return
		}
		if got, ok := mtUnquote(q); !ok || got != s {
			t.Fatalf("%q → %s → %q %v", s, q, got, ok)
		}
		// twice, as in the on-event of the safety entry
		qq, err := mtQuote("find where name=" + q)
		if err != nil {
			t.Fatal(err)
		}
		if got, ok := mtUnquote(qq); !ok || got != "find where name="+q {
			t.Fatalf("nested: %s", qq)
		}
		if ValidPort(MikroTik, s) && q != `"`+s+`"` {
			t.Fatalf("a valid port needs no escape: %s", q)
		}
		if ValidPort(Cisco, s) && strings.ContainsAny(s, " \t\r\n?;|\"") {
			t.Fatalf("a Cisco port with a separator: %q", s)
		}
	})
}

func TestQuoteRefuses(t *testing.T) {
	for _, s := range []string{"a\nb", "a\x00", "\x7f", "é"} {
		if q, err := mtQuote(s); err == nil {
			t.Errorf("%q → %s", s, q)
		}
	}
}

func TestParse(t *testing.T) {
	for s, want := range map[string]time.Duration{"1w2d03:04:05": 9*24*time.Hour + 3*time.Hour + 4*time.Minute + 5*time.Second, "00:00:07": 7 * time.Second, "5h3m2s": 5*time.Hour + 3*time.Minute + 2*time.Second, "3s": 3 * time.Second} {
		if d, ok := parseMTUptime(s); !ok || d != want {
			t.Errorf("%s: %v %v", s, d, ok)
		}
	}
	if _, ok := parseMTUptime("x"); ok {
		t.Error("x")
	}
	if d, ok := parseIOSUptime("1 year, 2 weeks, 1 day, 3 hours, 1 minute"); !ok || d != (365+15)*24*time.Hour+3*time.Hour+time.Minute {
		t.Error(d, ok)
	}
	if _, ok := parseIOSUptime("a while"); ok {
		t.Error("a while")
	}
	for _, x := range []struct {
		a, b string
		ok   bool
	}{{"7.16.2", "7.16.1", true}, {"7.16", "7.16.1", false}, {"7.17", "7.16.9", true}, {"7.17beta2", "7.17", false}, {"7.17", "7.17rc1", true}, {"7.16", "7.16", false}, {"x", "7.1", false}} {
		if newer(x.a, x.b) != x.ok {
			t.Errorf("newer %v", x)
		}
	}
}
