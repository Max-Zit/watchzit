package web

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Tick boxes and radios share one style in app.css; no template may size or
// colour them on its own, and "select all" boxes show the in-between state.
func TestCheckboxStyle(t *testing.T) {
	css, err := os.ReadFile("static/app.css")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"input[type=checkbox]:not([hidden]), input[type=radio]:not([hidden]) { -webkit-appearance: none; appearance: none;",
		"input[type=checkbox]:not([hidden]):checked {",
		"input[type=checkbox]:not([hidden]):indeterminate {",
		"input[type=radio]:not([hidden]):checked {",
		":focus-visible",
		":disabled",
		`:root[data-theme="dark"] { --cb-tick:`,
	} {
		if !strings.Contains(string(css), want) {
			t.Errorf("app.css lacks %q", want)
		}
	}
	if strings.Contains(string(css), "accent-color") {
		t.Error("app.css still uses accent-color: the shared tick box style replaces it")
	}
	js, err := os.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(js), ".indeterminate =") {
		t.Error("app.js does not set the in-between state of select-all boxes")
	}
	inline := regexp.MustCompile(`<input[^>]*type="(checkbox|radio)"[^>]*\sstyle=`)
	files, _ := filepath.Glob("templates/*.html")
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if inline.Match(b) {
			t.Errorf("%s: a tick box with its own inline style", f)
		}
	}
}
