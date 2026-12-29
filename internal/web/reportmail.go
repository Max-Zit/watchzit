package web

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The availability report by email: every Monday (the last 7 days) or on
// the 1st of a month (the last month), at 07:00 server time, with the CSV
// attached.

const settingReportMail = "report_mail"

// ReportMail is when and to whom the report goes.
type ReportMail struct {
	Every   string `json:"every"` // "" (off), week, month
	To      string `json:"to"`
	GroupID int64  `json:"group,omitempty"`
	Last    string `json:"last,omitempty"` // the period last sent, e.g. 2026-W44 or 2026-10
}

// current is the key and time of the last report day at now: Monday or the
// 1st, 07:00.
func (m ReportMail) current(now time.Time) (key, period string, at time.Time) {
	now = now.Local()
	switch m.Every {
	case "week":
		at = time.Date(now.Year(), now.Month(), now.Day()-(int(now.Weekday())+6)%7, 7, 0, 0, 0, now.Location())
		y, w := at.ISOWeek()
		return fmt.Sprintf("%d-W%02d", y, w), "7d", at
	case "month":
		at = time.Date(now.Year(), now.Month(), 1, 7, 0, 0, 0, now.Location())
		return at.Format("2006-01"), "lastmonth", at
	}
	return "", "", at
}

// due returns the key and period of the report due at now ("" if none) and
// the time it is made for. A report that could not be sent on its day is
// due on the days after it, for the time it should have been sent.
func (m ReportMail) due(now time.Time) (key, period string, at time.Time) {
	key, period, at = m.current(now)
	switch {
	case key == "" || key == m.Last || now.Before(at):
		return "", "", at
	case now.Local().YearDay() == at.YearDay():
		return key, period, now
	case m.Last == "": // never sent: the first one goes out on its day
		return "", "", at
	}
	return key, period, at
}

// reportPause is the time between two tries on the days after the report's
// own day.
const reportPause = 3 * time.Hour

// RunReportMail sends the report when it is due (checked every 10 minutes).
func (s *Server) RunReportMail(ctx context.Context) {
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := s.SendDueReport(ctx); err != nil {
				s.log.Error("report email", "err", err)
			}
		}
	}
}

// SendDueReport sends the report if one is due and not sent yet.
func (s *Server) SendDueReport(ctx context.Context) error {
	var m ReportMail
	if err := s.store.GetSetting(ctx, settingReportMail, &m); err != nil || m.Every == "" {
		return nil
	}
	now := s.now()
	key, period, at := m.due(now)
	if key == "" || now.Before(s.reportNext) {
		return nil
	}
	err := s.mailReport(ctx, m, period, at)
	if err != nil && wentOut(err) == nil { // some recipients were refused
		_ = s.store.Audit(ctx, "-", "server", "report.mail.failed", "settings", "availability report email: "+err.Error())
		err = nil
	}
	if err != nil {
		if at.Before(now) {
			s.reportNext = now.Add(reportPause)
		}
		_ = s.store.Audit(ctx, "-", "server", "report.mail.failed", "settings", "availability report email failed: "+err.Error())
		return err
	}
	_ = s.store.Audit(ctx, "-", "server", "report.mail", "settings", "availability report "+key+" sent to "+m.To)
	var fresh ReportMail // keep settings saved while the mail went out
	if err := s.store.GetSetting(ctx, settingReportMail, &fresh); err != nil {
		return err
	}
	if fresh.Every != m.Every {
		return nil // switched off, or another period: its own key decides
	}
	return s.store.SetSettingField(ctx, settingReportMail, "last", key)
}

// mailReport builds and sends the report of a period, as of at.
func (s *Server) mailReport(ctx context.Context, m ReportMail, period string, at time.Time) error {
	n := s.notifySettings(ctx)
	to, err := parseRecipients(m.To)
	if err != nil {
		return err
	}
	d, err := s.buildReport(ctx, period, m.GroupID, at)
	if err != nil {
		return err
	}
	lang := n.Lang
	if lang == "" {
		lang = "en"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %s – %s\n\n", translate(lang, "Availability report"), d.From.Format("2006-01-02"), d.To.Format("2006-01-02"))
	avg := "—"
	if d.Watched > 0 {
		avg = fmt.Sprintf("%.3f%%", d.Avg)
	}
	fmt.Fprintf(&b, "%s: %s\n%s: %s\n%s: %d\n%s: %d\n", translate(lang, "Average availability"), avg, translate(lang, "Downtime"), durationText(lang, d.Down), translate(lang, "Problems"), d.Problems, translate(lang, "Devices"), len(d.Rows))
	if n := d.NotWatched(); n > 0 {
		fmt.Fprintf(&b, "%s: %d\n", translate(lang, "Not watched"), n)
	}
	if len(d.SLA) > 0 {
		fmt.Fprintf(&b, "\n%s\n", translate(lang, "SLA by group"))
		for _, g := range d.SLA {
			if g.Watched == 0 {
				fmt.Fprintf(&b, "  %s: — / %.3f%% — %s\n", g.Name, g.Target, translate(lang, "Not watched"))
				continue
			}
			state := translate(lang, "met")
			if !g.Met {
				state = translate(lang, "missed")
			}
			fmt.Fprintf(&b, "  %s: %.3f%% / %.3f%% — %s\n", g.Name, g.Pct, g.Target, state)
		}
	}
	var rows []reportRow
	for _, r := range d.Rows {
		if r.Watched {
			rows = append(rows, r)
		}
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Pct < rows[j].Pct })
	if len(rows) > 0 && rows[0].Pct < 100 {
		fmt.Fprintf(&b, "\n%s\n", translate(lang, "Lowest availability"))
		for i, r := range rows {
			if i == 15 || r.Pct >= 100 {
				break
			}
			fmt.Fprintf(&b, "  %s (%s): %.3f%%, %s\n", r.Name, r.Address, r.Pct, durationText(lang, r.Down))
		}
	}
	if n.ConsoleURL != "" {
		fmt.Fprintf(&b, "\n%s/reports?period=%s&group=%d\n", n.ConsoleURL, d.Period, d.GroupID)
	}
	b.WriteString("\n-- \nWatchZit\n")
	var csv bytes.Buffer
	writeReportCSV(&csv, d)
	return sendMailFile(ctx, n.Email, to, "[WatchZit] "+translate(lang, "Availability report")+" "+d.From.Format("2006-01-02")+" – "+d.To.Format("2006-01-02"), b.String(),
		"watchzit-availability-"+d.From.Format("20060102")+"-"+d.To.Format("20060102")+".csv", csv.Bytes())
}

// handleReportMail saves the email schedule, or sends the report now.
func (s *Server) handleReportMail(w http.ResponseWriter, r *http.Request) {
	const back = "/reports"
	m := ReportMail{Every: r.FormValue("every"), To: strings.TrimSpace(r.FormValue("to"))}
	m.GroupID, _ = strconv.ParseInt(r.FormValue("group"), 10, 64)
	if m.Every != "week" && m.Every != "month" {
		m.Every = ""
	}
	if m.Every != "" || r.FormValue("do") == "now" {
		if _, err := parseRecipients(m.To); err != nil {
			s.redirectErr(w, r, back, err.Error())
			return
		}
	}
	if r.FormValue("do") == "now" {
		period := "7d"
		if m.Every == "month" {
			period = "lastmonth"
		}
		ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
		defer cancel()
		if err := s.mailReport(ctx, m, period, s.now()); err != nil {
			s.redirectErr(w, r, back, err.Error())
			return
		}
		s.audit(r, "report.mail", "settings", "availability report sent to %s", m.To)
		s.redirect(w, r, back, "Report sent.")
		return
	}
	var old ReportMail
	err := s.store.UpdateSetting(r.Context(), settingReportMail, &old, func() error {
		m.Last = old.Last
		if m.Every != old.Every {
			// set up in the middle of a week or month: the first report goes
			// out on its next day, not at once
			if key, _, at := m.current(s.now()); key != "" && s.now().Local().YearDay() != at.YearDay() {
				m.Last = key
			} else if m.Last == "" { // due today, and on the days after it should it fail
				m.Last = "-"
			}
		}
		old = m
		return nil
	})
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "settings.report.mail", "settings", "availability report email: %q to %s", m.Every, m.To)
	s.redirect(w, r, back, "Saved.")
}
