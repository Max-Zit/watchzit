package web_test

import (
	"context"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/store"
)

// TestAvailabilityOutagesAndWatched: an outage that two device-down
// triggers report counts once; a device no enabled device-down trigger
// covers is "not watched" in the page, the CSV and the email, and does not
// count in the average and the SLA.
func TestAvailabilityOutagesAndWatched(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c, _ := e.setupAdmin("192.168.1.10")
	c.post("/groups", "name", "Branch")
	c.post("/groups/1", "name", "Branch", "sla", "99")
	c.post("/devices/new", "name", "edge", "address", "10.0.0.1", "ping", "1")
	c.post("/devices/new", "name", "lamp", "address", "10.0.0.2", "ping", "1", "group", "1")
	if _, err := e.st.Pool().Exec(ctx, `UPDATE devices SET created_at=$1`, e.now.AddDate(0, 0, -40)); err != nil {
		t.Fatal(err)
	}
	outage := func(key string, from, to time.Duration) {
		t.Helper()
		id, err := e.st.OpenProblem(ctx, store.NewProblem{Key: key, DeviceID: 1, Severity: store.SeverityCritical, Title: "Device down", At: e.now.Add(-from)})
		if err == nil {
			err = e.st.ResolveProblem(ctx, id, e.now.Add(-to))
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	// all devices and its group: the same hour, one of them half an hour longer
	outage("t1:d1", 12*time.Hour, 11*time.Hour)
	outage("t9:d1", 12*time.Hour, 10*time.Hour+30*time.Minute)
	csv := func() string { return c.get("/reports.csv?period=30d").body }
	page := func() string {
		b := c.get("/reports?period=30d").body
		return b[strings.Index(b, "<main"):]
	}
	avg := func() string {
		m := regexp.MustCompile(`<b>([^<]+)</b><span>Average availability`).FindStringSubmatch(page())
		if m == nil {
			t.Fatal("no average")
		}
		return m[1]
	}
	if b := csv(); !strings.Contains(b, "edge,,10.0.0.1,99.792,5400,0,2,") || !strings.Contains(b, "lamp,Branch,10.0.0.2,100.000,0,") {
		t.Fatalf("csv: %s", b)
	}
	if strings.Contains(page(), "Not watched") || avg() != "99.90%" {
		t.Fatalf("average %s", avg())
	}

	// device-down for edge only: lamp is not watched
	changeTrigger(t, e.st, store.TriggerDeviceDown, func(in *store.TriggerInput) { in.DeviceID = 1 })
	if b := csv(); !strings.Contains(b, "edge,,10.0.0.1,99.792,") || !strings.Contains(b, "lamp,Branch,10.0.0.2,not watched,0,") {
		t.Fatalf("csv: %s", b)
	}
	if b := page(); strings.Count(b, `</i>Not watched</span>`) != 2 || !strings.Contains(b, "<b>1</b><span>Not watched") || strings.Contains(b, "100.000%") || strings.Contains(b, "</i>met") || avg() != "99.79%" {
		t.Fatalf("page, average %s: %s", avg(), b)
	}
	smtpPort, mails := fakeSMTP(t)
	c.post("/settings/notifications", "smtp_host", "127.0.0.1", "smtp_port", strconv.Itoa(smtpPort), "smtp_security", "none",
		"smtp_from", "WatchZit <watchzit@example.com>", "console_url", "https://monitor.example.com:8443", "lang", "")
	mail := func() string {
		t.Helper()
		if r := c.post("/reports/mail", "every", "", "to", "boss@example.com", "group", "0", "do", "now"); r.code != 303 {
			t.Fatalf("send now: %d", r.code)
		}
		select {
		case m := <-mails:
			return m
		case <-time.After(10 * time.Second):
			t.Fatal("no mail")
			return ""
		}
	}
	m := mail()
	if !strings.Contains(m, "Not watched: 1") || !strings.Contains(m, "Branch: ") || strings.Contains(m, "lamp (10.0.0.2)") || !strings.Contains(m, "edge (10.0.0.1)") {
		t.Fatalf("mail:\n%s", m)
	}

	// for the group: lamp is watched again, edge is not
	changeTrigger(t, e.st, store.TriggerDeviceDown, func(in *store.TriggerInput) { in.DeviceID, in.GroupID = 0, 1 })
	if b := csv(); !strings.Contains(b, "edge,,10.0.0.1,not watched,") || !strings.Contains(b, "lamp,Branch,10.0.0.2,100.000,") || avg() != "100.00%" {
		t.Fatalf("group trigger, average %s: %s", avg(), b)
	}

	// switched off: nothing is watched, there is no average
	changeTrigger(t, e.st, store.TriggerDeviceDown, func(in *store.TriggerInput) { in.GroupID, in.Enabled = 0, false })
	if b := csv(); strings.Count(b, "not watched") != 2 || avg() != "—" {
		t.Fatalf("nothing watched, average %s: %s", avg(), b)
	}
	if b := page(); !strings.Contains(b, "<b>2</b><span>Not watched") || !strings.Contains(b, "no enabled “Device down” trigger") {
		t.Fatal("the page does not explain")
	}
}
