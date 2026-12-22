package textcut

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestCut(t *testing.T) {
	for _, c := range []struct {
		in         string
		n          int
		cut, short string
	}{
		{"abc", 3, "abc", "abc"},
		{"abcd", 3, "abc", "abc…"},
		{"ažb", 2, "a", "a…"},
		{"ažb", 3, "až", "až…"},
		{"日本", 5, "日", "日…"},
		{"a\x00b", 9, "ab", "ab"},
		{"a\xc5", 9, "a?", "a?"},
		{"\xc5\xe2x", 1, "?", "?…"},
		{"ž", 1, "", "…"},
	} {
		if got := Cut(c.in, c.n); got != c.cut {
			t.Errorf("Cut(%q, %d) = %q, want %q", c.in, c.n, got, c.cut)
		}
		if got := Short(c.in, c.n); got != c.short {
			t.Errorf("Short(%q, %d) = %q, want %q", c.in, c.n, got, c.short)
		}
	}
	for _, s := range []string{strings.Repeat("ž", 50), strings.Repeat("日", 40), strings.Repeat("a😀", 30), "x" + strings.Repeat("\xe2", 99)} {
		for n := 1; n < 60; n++ {
			a := Short(s, n)
			if b := Short(a, n); a != b || !utf8.ValidString(a) {
				t.Fatalf("Short(%q, %d) is not stable: %q", s, n, b)
			}
		}
	}
}
