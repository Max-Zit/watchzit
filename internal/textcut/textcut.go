// Package textcut limits text from devices and services before it is
// stored, sent or shown: what comes out is always valid UTF-8 without NUL
// (PostgreSQL refuses both), also when the text was short enough.
package textcut

import (
	"strings"
	"unicode/utf8"
)

// Clean makes s valid UTF-8 without NUL; bad bytes become "?".
func Clean(s string) string {
	return strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), "?")
}

// Cut is s with at most n bytes, never cut inside a character.
func Cut(s string, n int) string {
	s = Clean(s)
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// Short is Cut with "…" after a text that was cut. Cutting its result
// again at the same length changes nothing.
func Short(s string, n int) string {
	s = Clean(s)
	if len(s) <= n {
		return s
	}
	return Cut(s, n) + "…"
}
