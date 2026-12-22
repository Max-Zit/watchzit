package alert

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/store"
)

// TestLongLogMessageCut: a long message whose cut would fall inside a
// character opens its problem like any other.
func TestLongLogMessageCut(t *testing.T) {
	v := newEval(t)
	dev := v.device("fw")
	v.trigger(store.TriggerInput{Name: "Errors", Kind: store.TriggerLog, Metric: "disk", Threshold: 7, ForS: 600})
	for _, pad := range []string{"", "x", "xx"} { // the 300th byte at every place of a character
		v.must(v.st.AddLogs(bg, []store.LogMessage{{At: v.now, DeviceID: dev, Source: netip.MustParseAddr("10.0.0.1"), Kind: store.LogSyslog, Severity: 3,
			Message: "disk " + pad + strings.Repeat("š€", 200)}}))
		v.want("message "+pad, "fw: Errors")
		v.wantTold("message "+pad, "problem fw: Errors")
		v.now = v.now.Add(time.Hour)
		v.want("later", "")
		v.told = nil
	}
}

// TestBadBytesInShortText: a short text of a check that is no valid UTF-8
// is stored too.
func TestBadBytesInShortText(t *testing.T) {
	v := newEval(t)
	c := v.check(v.device("old"), store.CheckICMP, "Ping")
	_, err := v.st.SaveResults(bg, []store.CheckResult{{CheckID: c, At: v.now, Status: store.StatusDown, Text: "Fehler: Ger\xe4t\x00 aus"}})
	v.must(err)
	v.now = v.now.Add(time.Minute)
	v.want("bad bytes", "old: Device down")
}

// TestOneProblemRefused: a problem the database refuses to open, change or
// resolve does not stop the others and their notifications.
func TestOneProblemRefused(t *testing.T) {
	v := newEval(t)
	var checks []int64
	for _, n := range []string{"a", "bad", "c"} {
		checks = append(checks, v.check(v.device(n), store.CheckICMP, "Ping"))
	}
	v.exec(`CREATE FUNCTION refuse() RETURNS trigger AS $$ BEGIN
		IF NEW.device_id = (SELECT id FROM devices WHERE name='bad') THEN RAISE EXCEPTION 'refused' USING ERRCODE='22021'; END IF; RETURN NEW; END $$ LANGUAGE plpgsql`)
	v.exec(`CREATE TRIGGER refuse BEFORE INSERT ON problems FOR EACH ROW EXECUTE FUNCTION refuse()`)
	v.result(store.StatusDown, nil, checks...)
	v.now = v.now.Add(time.Minute)
	v.want("one refused", "a: Device down, c: Device down")
	v.wantTold("one refused", "problem a: Device down", "problem c: Device down")

	v.exec(`DROP TRIGGER refuse ON problems`)
	v.want("taken", "a: Device down, bad: Device down, c: Device down")
	v.wantTold("taken", "problem bad: Device down")

	v.exec(`CREATE TRIGGER refuse BEFORE UPDATE ON problems FOR EACH ROW EXECUTE FUNCTION refuse()`)
	v.result(store.StatusUp, nil, checks...)
	v.want("one not resolved", "bad: Device down")
	v.wantTold("one not resolved", "resolved a: Device down", "resolved c: Device down")
	v.exec(`DROP TRIGGER refuse ON problems`)
	v.want("resolved later", "")
	v.wantTold("resolved later", "resolved bad: Device down")
}
