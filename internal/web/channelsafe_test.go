package web_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/alert"
	"github.com/max-zit/watchzit/internal/store"
	"github.com/max-zit/watchzit/internal/web"
)

// TestChannelErrorsHideAddress: the address of a channel is its key, so an
// error names only the host: in the audit log, at the channel and on the
// page, whether nobody answers or the service repeats the address.
func TestChannelErrorsHideAddress(t *testing.T) {
	const key, bot = "B0123456/s3cr3tHookKey", "123456789:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprintf(w, "Cannot %s %s", r.Method, r.URL.RequestURI())
	}))
	defer echo.Close()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := "http://" + l.Addr().String()
	_ = l.Close()
	for name, base := range map[string]string{"nobody": closed, "echo": echo.URL} {
		web.SetChannelAPIs(base)
		e := newEnv(t)
		ctx := context.Background()
		c, _ := e.setupAdmin("192.168.1.10")
		n := 0
		for _, f := range [][]string{
			{"kind", "webhook", "target", base + "/hooks/" + key},
			{"kind", "slack", "target", base + "/services/" + key},
			{"kind", "teams", "target", base + "/workflows/x?sig=" + "s3cr3tHookKey"},
			{"kind", "discord", "target", base + "/api/webhooks/" + key},
			{"kind", "ntfy", "target", base + "/s3cr3tHookKey"},
			{"kind", "smsgw", "target", base + "/send?user=me&password=s3cr3tHookKey&text={text}"},
			{"kind", "telegram", "target", "-1001234567890", "bot_token", bot},
		} {
			n++
			if r := c.post("/settings/notifications/channels", append(f, "name", "c"+strconv.Itoa(n), "min_severity", "info")...); r.code != 303 {
				t.Fatalf("%v: %d", f, r.code)
			}
			r := c.post("/settings/notifications/channels/" + strconv.Itoa(n) + "/test")
			if page := c.get(r.loc).body; strings.Contains(r.loc+page, "s3cr3tHookKey") || strings.Contains(r.loc+page, "AAAAAAAA") || !strings.Contains(page, "the channel") {
				t.Errorf("%s: %v: the page or its address shows the key, or no error", name, f)
			}
		}
		if err := e.srv.Notify(ctx, []alert.Event{{Kind: alert.EventProblem, Problem: store.Problem{Device: "d", Severity: "info", Title: "x", StartedAt: e.now}}}); err != nil {
			t.Fatal(err)
		}
		e.srv.WaitNotifications()
		chans, _ := e.st.Channels(ctx)
		for _, x := range chans {
			if x.LastError == "" || strings.Contains(x.LastError, "s3cr3tHookKey") || strings.Contains(x.LastError, "AAAAAAAA") {
				t.Errorf("%s: %s: error %q", name, x.Kind, x.LastError)
			}
		}
		au, _ := e.st.AuditEntries(ctx, store.AuditFilter{Limit: 200})
		failed := 0
		for _, a := range au {
			if a.Action == "notify.failed" {
				failed++
			}
			if strings.Contains(a.Detail, "s3cr3tHookKey") || strings.Contains(a.Detail, "AAAAAAAA") {
				t.Errorf("%s: audit %s: %s", name, a.Action, a.Detail)
			}
		}
		if failed != n {
			t.Errorf("%s: %d failures in the audit log, want %d", name, failed, n)
		}
	}
}

// TestChannelTextsAreText: a name or a log message with links, mentions or
// Markdown is shown as it is written.
func TestChannelTextsAreText(t *testing.T) {
	var mu sync.Mutex
	got := map[string]map[string]any{}
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		var v map[string]any
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &v)
		mu.Lock()
		got[strings.Trim(r.URL.Path, "/")] = v
		mu.Unlock()
	}))
	defer srv.Close()
	e := newEnv(t)
	c, _ := e.setupAdmin("192.168.1.10")
	c.post("/settings/notifications", "smtp_port", "587", "smtp_security", "starttls", "console_url", "https://m.example.com")
	for _, k := range []string{"slack", "teams", "discord"} {
		c.post("/settings/notifications/channels", "name", k, "kind", k, "target", srv.URL+"/"+k, "min_severity", "info")
	}
	const detail = "<!channel> <https://evil.example|open> [open](https://evil.example) @everyone a_b & *c*"
	_ = e.srv.Notify(context.Background(), []alert.Event{{Kind: alert.EventProblem, Problem: store.Problem{DeviceID: 7, Device: "sw_1_a", Severity: "info", Title: "x", Detail: detail, StartedAt: e.now}}})
	e.srv.WaitNotifications()
	mu.Lock()
	defer mu.Unlock()
	slack, _ := got["slack"]["text"].(string)
	if !strings.Contains(slack, "&lt;!channel&gt; &lt;https://evil.example|open&gt;") || !strings.Contains(slack, "a_b &amp; *c*") || !strings.HasSuffix(slack, " <https://m.example.com/devices/7>") {
		t.Errorf("Slack: %s", slack)
	}
	discord, _ := got["discord"]["content"].(string)
	if !strings.Contains(discord, `\[open\](https://evil.example)`) || !strings.Contains(discord, `sw\_1\_a`) || !strings.HasSuffix(discord, "\nhttps://m.example.com/devices/7") {
		t.Errorf("Discord: %s", discord)
	}
	if m, _ := got["discord"]["allowed_mentions"].(map[string]any); m == nil || len(m["parse"].([]any)) != 0 {
		t.Errorf("Discord may mention: %v", got["discord"])
	}
	card, _ := json.Marshal(got["teams"]["attachments"])
	var cards []struct {
		Content struct {
			Body []struct {
				Type, Text string
				Inlines    []struct{ Type, Text string }
			}
		}
	}
	if err := json.Unmarshal(card, &cards); err != nil || len(cards) != 1 || len(cards[0].Content.Body) != 2 {
		t.Fatalf("Teams: %s", card)
	}
	text, link := cards[0].Content.Body[0], cards[0].Content.Body[1]
	if text.Type != "RichTextBlock" || len(text.Inlines) != 1 || text.Inlines[0].Type != "TextRun" || !strings.HasSuffix(text.Inlines[0].Text, detail) {
		t.Errorf("Teams text: %+v", text)
	}
	if link.Type != "TextBlock" || link.Text != "[Open](https://m.example.com/devices/7)" {
		t.Errorf("Teams link: %+v", link)
	}
}

// TestMailSentOnce: a mail server that took the message and then hangs up
// does not get it again.
func TestMailSentOnce(t *testing.T) {
	e := newEnv(t)
	c, _ := e.setupAdmin("192.168.1.10")
	port, mails := fakeSMTP(t)
	smtpHangsUp.Store(true)
	defer smtpHangsUp.Store(false)
	c.post("/settings/notifications", "smtp_host", "127.0.0.1", "smtp_port", strconv.Itoa(port), "smtp_security", "none", "smtp_from", "w@example.com")
	c.post("/settings/notifications/channels", "name", "m", "kind", "email", "target", "a@example.com", "min_severity", "info")
	e.srv.NotifyRetry = []time.Duration{time.Millisecond, time.Millisecond}
	_ = e.srv.Notify(context.Background(), events(1))
	e.srv.WaitNotifications()
	if len(mails) != 1 {
		t.Fatalf("%d mails, want 1", len(mails))
	}
}

// TestLateReportMail: a weekly report that could not be sent on Monday goes
// out later in the week, for the same seven days, not every ten minutes;
// one that was set up in the middle of a week waits for the next Monday.
func TestLateReportMail(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	at := func(day, hour int) { e.now = time.Date(2026, 11, day, hour, 0, 0, 0, time.Local) } // the 2nd is a Monday
	at(4, 12)
	c, _ := e.setupAdmin("192.168.1.10")
	due := func(want bool) {
		t.Helper()
		if err := e.srv.SendDueReport(ctx); (err != nil) != want {
			t.Fatalf("%v: tried %v (%v), want %v", e.now, err != nil, err, want)
		}
	}
	c.post("/reports/mail", "every", "week", "to", "boss@example.com", "group", "0")
	due(false) // set up on a Wednesday
	at(9, 6)
	due(false)
	at(9, 8)
	due(true) // no mail server yet
	e.now = e.now.Add(10 * time.Minute)
	due(true)
	at(10, 8)
	due(true)
	e.now = e.now.Add(10 * time.Minute)
	due(false) // a pause
	port, mails := fakeSMTP(t)
	if err := e.st.SetSetting(ctx, "notify", web.NotifySettings{Email: web.EmailSettings{Host: "127.0.0.1", Port: port, Security: "none", From: "w@example.com"}}); err != nil {
		t.Fatal(err)
	}
	at(11, 9)
	due(false)
	if len(mails) != 1 {
		t.Fatalf("%d mails", len(mails))
	}
	if m := <-mails; !strings.Contains(m, "watchzit-availability-20261102-20261109.csv") {
		t.Fatalf("not the week before Monday:\n%.600s", m)
	}
	at(12, 9)
	due(false)
	at(16, 9)
	due(false)
	if len(mails) != 1 {
		t.Fatalf("%d mails on the next Monday", len(mails))
	}
}
