//go:build windows

package agent

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/max-zit/watchzit/internal/proto"
)

// readEvents asks wevtutil for critical and error events of the System and
// Application logs since a time (the newest, when there are many).
func readEvents(ctx context.Context, since time.Time) ([]proto.Event, error) {
	exe := filepath.Join(os.Getenv("SystemRoot"), "System32", "wevtutil.exe")
	q := "*[System[(Level=1 or Level=2) and TimeCreated[@SystemTime>='" + since.UTC().Format("2006-01-02T15:04:05.000Z") + "']]]"
	var all []proto.Event
	var errs []error
	for _, log := range []string{"System", "Application"} {
		query := func(format string) (out []byte, skipped bool, err error) {
			cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
			defer cancel()
			var msg bytes.Buffer
			cmd := exec.CommandContext(cctx, exe, "qe", log, "/q:"+q, "/f:"+format, "/c:200", "/rd:true", "/uni:true") // #nosec G204 G702 -- fixed program; the query holds only a formatted time
			cmd.Stderr = &msg
			out, err = cmd.Output()
			return out, msg.Len() > 0, err
		}
		out, skipped, err := query("RenderedXml")
		if err != nil {
			errs = append(errs, err)
			continue
		}
		evs := parseWinEvents(utf16Text(out))
		if skipped {
			// it leaves out events whose program did not register its texts:
			// those come as they were written
			if raw, _, err := query("XML"); err == nil {
				evs = addMissing(evs, parseWinEvents(utf16Text(raw)))
			}
		}
		for _, e := range evs {
			all = append(all, e.Event)
		}
	}
	if len(all) == 0 && len(errs) == 2 {
		return nil, errors.Join(errs...)
	}
	return all, nil
}

type winEvent struct {
	System struct {
		Provider struct {
			Name string `xml:"Name,attr"`
		} `xml:"Provider"`
		EventID     int `xml:"EventID"`
		Level       int `xml:"Level"`
		TimeCreated struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
		RecordID uint64 `xml:"EventRecordID"`
		Channel  string `xml:"Channel"`
	} `xml:"System"`
	Message string   `xml:"RenderingInfo>Message"`
	Data    []string `xml:"EventData>Data"`
}

// readEvent is an event with its number in the log.
type readEvent struct {
	proto.Event
	record uint64
}

// addMissing adds the events of more that evs does not have.
func addMissing(evs, more []readEvent) []readEvent {
	have := map[uint64]bool{}
	for _, e := range evs {
		have[e.record] = true
	}
	for _, e := range more {
		if !have[e.record] {
			evs = append(evs, e)
		}
	}
	return evs
}

// utf16Text decodes what wevtutil writes with /uni:true. Without it, it
// writes the code page of the system, where the first letter like "ä" or
// "č" ended the reading.
func utf16Text(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return strings.TrimPrefix(string(utf16.Decode(u)), "\uFEFF")
}

// reBadRef are references to characters XML does not allow; some drivers
// write them into their messages.
var reBadRef = regexp.MustCompile(`&#(x0*([0-8bcefBCEF]|1[0-9a-fA-F])|0*([0-8]|1[124-9]|2[0-9]|3[01]));`)

// parseWinEvents reads the <Event> elements wevtutil prints one after the
// other, each on its own: one that cannot be read hides no other.
func parseWinEvents(s string) []readEvent {
	const end = "</Event>"
	var evs []readEvent
	for {
		i := strings.Index(s, end)
		if i < 0 {
			return evs
		}
		one := s[:i+len(end)]
		s = s[i+len(end):]
		one = reBadRef.ReplaceAllString(one, " ")
		one = strings.Map(func(r rune) rune {
			if r < ' ' && r != '\t' && r != '\n' && r != '\r' || r == 0xFFFE || r == 0xFFFF {
				return ' '
			}
			return r
		}, one)
		var e winEvent
		if xml.Unmarshal([]byte(one), &e) != nil { // #nosec G709 -- the output of wevtutil on this computer, read into plain fields
			continue
		}
		at, _ := time.Parse(time.RFC3339Nano, e.System.TimeCreated.SystemTime)
		lvl := 3 // error
		if e.System.Level == 1 {
			lvl = 2 // critical
		}
		msg := strings.Join(strings.Fields(e.Message), " ")
		if msg == "" { // without a registered text: what the program passed on
			msg = strings.Join(strings.Fields(strings.Join(e.Data, " ")), " ")
		}
		if msg == "" {
			msg = "(no text)"
		}
		evs = append(evs, readEvent{record: e.System.RecordID,
			Event: proto.Event{Time: at.UTC(), Level: lvl, Source: e.System.Provider.Name, Log: e.System.Channel, ID: e.System.EventID, Message: msg}})
	}
}
