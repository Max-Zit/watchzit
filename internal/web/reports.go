package web

import (
	"context"
	"encoding/csv"
	"io"
	"math"
	"net/http"
	"sort"
	"strconv"
	"time"

	"github.com/max-zit/watchzit/internal/store"
)

// Availability reports: per device over a period, from "device down"
// problems; time in maintenance is planned and does not count against it.
// A device no enabled "device down" trigger covers has no such problems:
// it is not watched, which is not the same as always up.

type reportRow struct {
	store.AvailabilityRow
	Pct     float64 // availability in percent (only of a watched device)
	PingAvg float64 // average ping time in ms (-1 = none)
	Target  float64 // SLA target of its group (0 = none)
}

// groupSLA is one group of the report: its availability over all its
// watched devices (weighted by time) against its target.
type groupSLA struct {
	Name       string
	Devices    int
	Watched    int // of them, those the availability is of (0: it has none)
	Pct        float64
	Target     float64
	Met        bool
	down, span time.Duration
}

type reportData struct {
	Period   string
	Periods  []string
	GroupID  int64
	Groups   []store.Group
	From, To time.Time
	Rows     []reportRow
	Avg      float64 // of the watched devices
	Watched  int     // how many are (0: no average)
	Down     time.Duration
	Problems int
	Query    string
	SLA      []*groupSLA // groups with a target
	Mail     *ReportMail // the email schedule (administrators)
}

var reportPeriods = []string{"7d", "30d", "90d", "month", "lastmonth"}

// reportRange turns a period name into its start and end.
func reportRange(period string, now time.Time) (time.Time, time.Time) {
	now = now.Local()
	switch period {
	case "7d":
		return now.AddDate(0, 0, -7), now
	case "90d":
		return now.AddDate(0, 0, -90), now
	case "month":
		return time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, now.Location()), now
	case "lastmonth":
		end := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, now.Location())
		return end.AddDate(0, -1, 0), end
	}
	return now.AddDate(0, 0, -30), now
}

// NotWatched counts the devices without an availability.
func (d *reportData) NotWatched() int { return len(d.Rows) - d.Watched }

func (s *Server) report(r *http.Request) (*reportData, error) {
	group, _ := strconv.ParseInt(r.FormValue("group"), 10, 64)
	return s.buildReport(r.Context(), r.FormValue("period"), group, s.now())
}

// buildReport makes the availability report of a period and group, as of at.
func (s *Server) buildReport(ctx context.Context, period string, group int64, at time.Time) (*reportData, error) {
	d := &reportData{Period: period, Periods: reportPeriods, GroupID: group}
	if d.Period == "" {
		d.Period = "30d"
	}
	d.From, d.To = reportRange(d.Period, at)
	d.Query = "period=" + d.Period + "&group=" + strconv.FormatInt(d.GroupID, 10)
	var err error
	if d.Groups, err = s.store.Groups(ctx); err != nil {
		return nil, err
	}
	rows, err := s.store.Availability(ctx, d.From, d.To, d.GroupID)
	if err != nil {
		return nil, err
	}
	targets, bySLA := map[string]float64{}, map[string]*groupSLA{}
	for _, g := range d.Groups {
		if g.SLA > 0 {
			targets[g.Name] = g.SLA
		}
	}
	var sum float64
	for _, a := range rows {
		start := d.From
		if a.CreatedAt.After(start) {
			start = a.CreatedAt
		}
		span := d.To.Sub(start) - a.Planned
		row := reportRow{AvailabilityRow: a, PingAvg: -1}
		if a.Watched {
			row.Pct = 100
		}
		if a.Watched && span > 0 {
			row.Pct = math.Max(0, math.Round((1-float64(a.Down)/float64(span))*100000)/1000)
		}
		if t := targets[a.Group]; t > 0 {
			row.Target = t
			g := bySLA[a.Group]
			if g == nil {
				g = &groupSLA{Name: a.Group, Target: t}
				bySLA[a.Group] = g
				d.SLA = append(d.SLA, g)
			}
			g.Devices++
			if a.Watched {
				g.Watched++
				if span > 0 {
					g.down += a.Down
					g.span += span
				}
			}
		}
		if a.PingRTT != 0 {
			if res, err := s.tsdb.Query(ctx, a.PingRTT, d.From, d.To, 300); err == nil {
				var tot, n float64
				for _, p := range res.Points {
					if !math.IsNaN(p.Avg) && p.N > 0 {
						tot += p.Avg * p.N
						n += p.N
					}
				}
				if n > 0 {
					row.PingAvg = math.Round(tot/n*100) / 100
				}
			}
		}
		if a.Watched {
			sum += row.Pct
			d.Watched++
		}
		d.Down += a.Down
		d.Problems += a.Problems
		d.Rows = append(d.Rows, row)
	}
	if d.Watched > 0 {
		d.Avg = math.Round(sum/float64(d.Watched)*1000) / 1000
	}
	for _, g := range d.SLA {
		g.Pct = 100
		if g.span > 0 {
			g.Pct = math.Max(0, math.Round((1-float64(g.down)/float64(g.span))*100000)/1000)
		}
		g.Met = g.Watched > 0 && g.Pct >= g.Target
	}
	sort.Slice(d.SLA, func(i, j int) bool { return d.SLA[i].Name < d.SLA[j].Name })
	return d, nil
}

func (s *Server) handleReports(w http.ResponseWriter, r *http.Request) {
	d, err := s.report(r)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if u := userFrom(r); u != nil && u.IsAdmin() {
		d.Mail = &ReportMail{}
		_ = s.store.GetSetting(r.Context(), settingReportMail, d.Mail)
	}
	s.render(w, r, http.StatusOK, "reports", &Page{Title: "Reports", Nav: "reports", Data: d})
}

// handleReportCSV sends the same report as CSV (for spreadsheets).
func (s *Server) handleReportCSV(w http.ResponseWriter, r *http.Request) {
	d, err := s.report(r)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="watchzit-availability-`+d.From.Format("20060102")+"-"+d.To.Format("20060102")+`.csv"`)
	writeReportCSV(w, d)
}

// writeReportCSV writes a report as CSV.
func writeReportCSV(w io.Writer, d *reportData) {
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"device", "group", "address", "availability_pct", "downtime_s", "maintenance_s", "problems", "ping_avg_ms", "from", "to"})
	for _, x := range d.Rows {
		pct := "not watched"
		if x.Watched {
			pct = strconv.FormatFloat(x.Pct, 'f', 3, 64)
		}
		ping := ""
		if x.PingAvg >= 0 {
			ping = strconv.FormatFloat(x.PingAvg, 'f', 2, 64)
		}
		_ = cw.Write([]string{csvSafe(x.Name), csvSafe(x.Group), csvSafe(x.Address), pct,
			strconv.FormatInt(int64(x.Down.Seconds()), 10), strconv.FormatInt(int64(x.Planned.Seconds()), 10), strconv.Itoa(x.Problems), ping,
			d.From.Format(time.RFC3339), d.To.Format(time.RFC3339)})
	}
	cw.Flush()
}

// csvSafe keeps spreadsheets from reading a cell as a formula.
func csvSafe(s string) string {
	if s != "" && (s[0] == '=' || s[0] == '+' || s[0] == '-' || s[0] == '@' || s[0] == '\t' || s[0] == '\r') {
		return "'" + s
	}
	return s
}
