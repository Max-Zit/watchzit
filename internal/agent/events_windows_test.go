//go:build windows

package agent

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

func TestParseWinEvents(t *testing.T) {
	x := `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='disk'/><EventID>7</EventID><Level>2</Level><TimeCreated SystemTime='2026-11-02T10:00:00.1234567Z'/><Channel>System</Channel></System><RenderingInfo Culture='en-US'><Message>The device, \Device\Harddisk1\DR1, has a bad block.</Message></RenderingInfo></Event>` +
		`<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Application Error'/><EventID>1000</EventID><Level>1</Level><TimeCreated SystemTime='2026-11-02T10:01:00Z'/><Channel>Application</Channel></System></Event>`
	evs := parseWinEvents(x)
	if len(evs) != 2 || evs[0].Source != "disk" || evs[0].ID != 7 || evs[0].Level != 3 || evs[0].Log != "System" || evs[1].Level != 2 || evs[1].Message != "(no text)" {
		t.Fatalf("%+v", evs)
	}
	if evs[0].Time.Minute() != 0 || evs[1].Time.Minute() != 1 {
		t.Fatalf("times %v %v", evs[0].Time, evs[1].Time)
	}
}

// TestReadEventsHere: wevtutil answers on this computer.
func TestReadEventsHere(t *testing.T) {
	if _, err := readEvents(context.Background(), time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
}

// Letters outside ASCII arrive whole, and one event that cannot be read
// (or holds characters XML does not allow) hides no other.
func TestWinEventsOneByOne(t *testing.T) {
	ev := func(msg string) string {
		return `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Dienst'/><EventID>7</EventID><Level>2</Level><TimeCreated SystemTime='2026-11-02T10:00:00Z'/><Channel>System</Channel></System><RenderingInfo><Message>` + msg + `</Message></RenderingInfo></Event>`
	}
	x := "\uFEFF" + ev("Der Datenträger čuva 😀") + "\r\n" + ev("bad <tag") + ev("a&#x0;b&#11;c\x01d") + ev("last")
	var b []byte
	for _, u := range utf16.Encode([]rune(x)) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	evs := parseWinEvents(utf16Text(b))
	if len(evs) != 3 || evs[0].Message != "Der Datenträger čuva 😀" || evs[1].Message != "a b c d" || evs[2].Message != "last" {
		t.Fatalf("%+v", evs)
	}
}

// The names of Hyper-V machines come as ASCII, whatever the code page is.
func TestHyperVNames(t *testing.T) {
	script := "function Get-VM { [pscustomobject]@{VMId='1'; Name=([string][char]0x10d + [char]0xe4 + [char]::ConvertFromUtf32(0x1F600) + [char]34 + '\\'); State='Running'} }\n" + hyperVScript
	out, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script).Output()
	if err != nil {
		t.Fatal(err)
	}
	var v []struct{ Name string }
	if err := json.Unmarshal(out, &v); err != nil || len(v) != 1 || v[0].Name != "čä😀\"\\" {
		t.Fatalf("%v %q", err, out)
	}
	if strings.ContainsFunc(string(out), func(r rune) bool { return r > 126 }) {
		t.Fatalf("not ASCII: %q", out)
	}
}

// An event without a registered text is taken from the plain form, once.
func TestWinEventsWithoutText(t *testing.T) {
	ev := func(rec, rest string) string {
		return `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='App'/><EventID Qualifiers='0'>7</EventID><Level>2</Level><TimeCreated SystemTime='2026-11-02T10:00:00Z'/><EventRecordID>` + rec + `</EventRecordID><Channel>Application</Channel></System>` + rest + `</Event>`
	}
	data := `<EventData><Data>disk</Data><Data>full
now</Data><Binary>00</Binary></EventData>`
	evs := addMissing(parseWinEvents(ev("5", data+`<RenderingInfo><Message>whole text</Message></RenderingInfo>`)), parseWinEvents(ev("5", data)+ev("6", data)))
	if len(evs) != 2 || evs[0].Message != "whole text" || evs[1].Message != "disk full now" {
		t.Fatalf("%+v", evs)
	}
}
