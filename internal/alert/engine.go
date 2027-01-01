// Package alert turns check results into problems: every few seconds it
// evaluates the triggers against the latest state of devices and checks,
// opens and resolves problems, applies maintenance windows and device
// dependencies, and hands what changed to the notifier.
package alert

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/max-zit/watchzit/internal/store"
	"github.com/max-zit/watchzit/internal/textcut"
)

// Event kinds.
const (
	EventProblem  = "problem"
	EventResolved = "resolved"
)

// Event is a problem to send: it started (or stopped being suppressed) or
// it was resolved.
type Event struct {
	Kind    string
	Problem store.Problem
}

// Engine evaluates triggers.
type Engine struct {
	st  *store.Store
	log *slog.Logger
	now func() time.Time
	// Notify takes the events of an evaluation over (may be nil). It keeps
	// them safe and marks their problems as told (Store.QueueNotices does
	// both at once); after an error the next evaluation tells them again.
	Notify func(ctx context.Context, events []Event) error
	// Every is the evaluation period.
	Every time.Duration
	// History reads the stored values of a check's metric (forecast
	// triggers; nil: they never fire).
	History func(ctx context.Context, checkID int64, metric string, from, to time.Time) ([]Point, error)
	// HourlyHistory reads hourly averages of a check's metric (anomaly
	// triggers learn the usual value per hour of the week from them).
	HourlyHistory func(ctx context.Context, checkID int64, metric string, from, to time.Time) ([]Point, error)

	mu        sync.Mutex // one evaluation at a time
	started   time.Time  // since when evaluations run without a gap (see resume)
	lastDone  time.Time  // the end of the last evaluation that worked
	intervals map[int64]interval
	down      map[int64]bool      // devices that were down at the last evaluation
	back      map[int64]time.Time // devices that were down: since when they are not
	pending   map[string]time.Time
	still     map[string]time.Time // when a pending value was last seen out of range
	missing   map[string]missing   // open problems whose check is up without the value
	trends    map[string]trend
	trendTime time.Duration // spent on histories in this evaluation (trends and baselines)
	baselines map[string]*baseline
	kick      chan struct{}
}

// New creates an engine.
func New(st *store.Store, log *slog.Logger) *Engine {
	return &Engine{st: st, log: log, now: time.Now, Every: 15 * time.Second, pending: map[string]time.Time{}, still: map[string]time.Time{}, missing: map[string]missing{},
		down: map[int64]bool{}, back: map[int64]time.Time{}, trends: map[string]trend{}, baselines: map[string]*baseline{}, kick: make(chan struct{}, 1)}
}

// SetClock replaces the clock (tests).
func (e *Engine) SetClock(now func() time.Time) { e.now = now }

// Kick asks for an evaluation soon (a check changed status).
func (e *Engine) Kick() {
	select {
	case e.kick <- struct{}{}:
	default:
	}
}

// Run evaluates until ctx ends.
func (e *Engine) Run(ctx context.Context) {
	t := time.NewTicker(e.Every)
	defer t.Stop()
	purge := time.NewTicker(6 * time.Hour)
	defer purge.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-e.kick:
			// let a batch of results land first
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
		case <-purge.C:
			if n, err := e.st.PurgeProblems(ctx, e.now().AddDate(-1, 0, 0)); err == nil && n > 0 {
				e.log.Info("old problems deleted", "count", n)
			}
			continue
		}
		if err := e.Evaluate(ctx); err != nil && ctx.Err() == nil {
			e.log.Error("alert evaluation failed", "err", err)
		}
	}
}

// condition is a problem that should be open now.
type condition struct {
	trigger  *store.Trigger
	device   *store.AlertDevice
	check    *store.AlertCheck // nil for device_down
	detail   string
	suppress string
	planned  time.Time // since when the maintenance window is on
	ha       int64     // HA group of an ha_degraded problem
	log      bool      // a log trigger's problem
}

func (c *condition) key() string {
	if c.ha != 0 {
		return "t" + strconv.FormatInt(c.trigger.ID, 10) + ":ha" + strconv.FormatInt(c.ha, 10)
	}
	k := "t" + strconv.FormatInt(c.trigger.ID, 10) + ":d" + strconv.FormatInt(c.device.ID, 10)
	if c.log {
		return k + ":log"
	}
	if c.check != nil {
		k += ":c" + strconv.FormatInt(c.check.ID, 10)
	}
	return k
}

// Evaluate runs the triggers once.
func (e *Engine) Evaluate(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	e.resume(now)
	e.trendTime = 0
	triggers, err := e.st.Triggers(ctx)
	if err != nil {
		return err
	}
	devs, checks, err := e.st.AlertInputs(ctx)
	if err != nil {
		return err
	}
	open, err := e.st.OpenProblems(ctx)
	if err != nil {
		return err
	}
	maint, err := e.st.Maintenances(ctx, now)
	if err != nil {
		return err
	}
	e.noteIntervals(checks, now)
	e.noteReturns(devs, now)
	byID := make(map[int64]*store.AlertDevice, len(devs))
	for i := range devs {
		byID[devs[i].ID] = &devs[i]
	}
	checksOf := map[int64][]*store.AlertCheck{}
	for i := range checks {
		c := &checks[i]
		checksOf[c.DeviceID] = append(checksOf[c.DeviceID], c)
	}
	openByKey := make(map[string]*store.Problem, len(open))
	for _, p := range open {
		openByKey[p.Key] = p
	}

	// enabled device-down triggers: check-down and no-data stay quiet on a
	// down device only where one of them speaks for it
	var downTriggers []*store.Trigger
	for _, t := range triggers {
		if t.Enabled && t.Kind == store.TriggerDeviceDown {
			downTriggers = append(downTriggers, t)
		}
	}

	active := map[string]*condition{}
	seenPending := map[string]bool{}
	for _, t := range triggers {
		if !t.Enabled {
			continue
		}
		if t.Kind == store.TriggerForecast {
			for i := range devs {
				d := &devs[i]
				if d.Paused || (t.DeviceID != 0 && t.DeviceID != d.ID) || (t.GroupID != 0 && t.GroupID != d.GroupID) {
					continue
				}
				for _, c := range e.matchForecast(ctx, t, d, checksOf[d.ID], now, openByKey) {
					active[c.key()] = c
				}
			}
			continue
		}
		if t.Kind == store.TriggerAnomaly {
			for i := range devs {
				d := &devs[i]
				if d.Paused || (t.DeviceID != 0 && t.DeviceID != d.ID) || (t.GroupID != 0 && t.GroupID != d.GroupID) {
					continue
				}
				for _, c := range e.matchAnomaly(ctx, t, d, checksOf[d.ID], now, openByKey, seenPending) {
					active[c.key()] = c
				}
			}
			continue
		}
		if t.Kind == store.TriggerHADegraded {
			for _, c := range e.matchHA(ctx, t, byID, now, openByKey, seenPending) {
				active[c.key()] = c
			}
			continue
		}
		var logsOf map[int64][]*store.LogMessage
		if t.Kind == store.TriggerLog {
			if logsOf, err = e.logsFor(ctx, t, devs, now); err != nil {
				return err
			}
		}
		for i := range devs {
			d := &devs[i]
			if d.Paused || (t.DeviceID != 0 && t.DeviceID != d.ID) || (t.GroupID != 0 && t.GroupID != d.GroupID) {
				continue
			}
			if t.Kind == store.TriggerLog {
				if c := matchLog(t, d, logsOf[d.ID], now); c != nil {
					active[c.key()] = c
				}
				continue
			}
			for _, c := range e.match(t, d, checksOf[d.ID], now, openByKey, seenPending, downTriggers) {
				active[c.key()] = c
			}
		}
	}
	for k := range e.pending {
		if !seenPending[k] {
			delete(e.pending, k)
			delete(e.still, k)
		}
	}

	for k, m := range e.missing {
		if !m.seen.Equal(now) {
			delete(e.missing, k)
		}
	}

	// Suppression: maintenance first, then a down parent somewhere above.
	for k, c := range active {
		from, planned := inMaintenance(maint, c.device, now)
		switch {
		case planned:
			c.suppress, c.planned = "maintenance", from
		case parentDown(byID, c.device), e.afterParent(byID, c, checksOf[c.device.ID], openByKey[k], now):
			c.suppress = "dependency"
		}
	}

	// From here on problems are written and told: a change that is stored
	// is never found again, so this part is finished also when the server
	// stops, and what was collected goes out however it ends.
	ctx, done := finish(ctx)
	defer done()
	var events []Event // new problems; "resolved" is read from the database
	defer func() { e.tell(ctx, events, now) }()
	for _, p := range open {
		c := active[p.Key]
		if c == nil {
			if err := e.oneFailed("resolve", p.Key, e.st.ResolveProblem(ctx, p.ID, now)); err != nil {
				if !store.RefusedOne(err) {
					return err
				}
			}
			continue // a refused one is tried again next time
		}
		detail := store.ProblemDetail(c.detail) // as stored, so a long one is not written again every time
		if c.trigger.Severity != p.Severity || c.trigger.Name != p.Title || detail != p.Detail || c.suppress != p.Suppressed {
			if err := e.oneFailed("update", p.Key, e.st.UpdateProblem(ctx, p.ID, c.trigger.Severity, c.trigger.Name, detail, c.suppress)); err != nil && !store.RefusedOne(err) {
				return err
			}
			p.Severity, p.Title, p.Detail, p.Suppressed = c.trigger.Severity, c.trigger.Name, detail, c.suppress
		}
		if p.Suppressed == "" && p.NotifiedAt == nil {
			// suppressed until now (maintenance over, parent back up)
			events = append(events, Event{Kind: EventProblem, Problem: *p})
		}
	}
	for k, c := range active {
		if openByKey[k] != nil {
			continue
		}
		since := now
		if c.check != nil && c.trigger.Kind == store.TriggerCheckDown {
			since = c.check.StatusSince
		} else if c.trigger.Kind == store.TriggerDeviceDown {
			since = c.device.StatusSince
		} else if p, ok := e.pending[k]; ok {
			since = p
		}
		n := store.NewProblem{Key: k, TriggerID: c.trigger.ID, DeviceID: c.device.ID, Severity: c.trigger.Severity, Title: c.trigger.Name,
			Detail: c.detail, Suppressed: c.suppress, At: since, PlannedAt: c.planned}
		if c.check != nil {
			n.CheckID = c.check.ID
		}
		id, err := e.st.OpenProblem(ctx, n)
		if e.oneFailed("open", k, err) != nil && !store.RefusedOne(err) {
			return err
		}
		if id == 0 {
			continue
		}
		e.log.Info("problem", "device", c.device.Name, "trigger", c.trigger.Name, "detail", c.detail, "suppressed", c.suppress)
		if c.suppress == "" {
			p := store.Problem{ID: id, Key: k, TriggerID: c.trigger.ID, DeviceID: c.device.ID, Device: c.device.Name, Address: c.device.Address,
				Severity: c.trigger.Severity, Title: c.trigger.Name, Detail: c.detail, StartedAt: since}
			if c.check != nil {
				p.CheckID, p.Check = c.check.ID, c.check.Name
			}
			events = append(events, Event{Kind: EventProblem, Problem: p})
		}
	}
	e.lastDone = e.now().Round(0)
	return nil
}

// finishTime is how long an evaluation may still write after the server
// was told to stop.
const finishTime = 10 * time.Second

// finish is a context that outlives ctx by finishTime.
func finish(ctx context.Context) (context.Context, context.CancelFunc) {
	out, cancel := context.WithCancel(context.WithoutCancel(ctx))
	stop := context.AfterFunc(ctx, func() { time.AfterFunc(finishTime, cancel) })
	return out, func() { stop(); cancel() }
}

// tellFor is how long after its end a problem is still told as resolved
// (the server or its database was away meanwhile).
const tellFor = 24 * time.Hour

// tell hands the events of an evaluation to the notifier: first the
// problems that are resolved, as the database knows them (also those of an
// evaluation that was cut off), then the new ones. When the database does
// not answer, both wait for the next evaluation: neither is marked.
func (e *Engine) tell(ctx context.Context, events []Event, now time.Time) {
	over, err := e.st.UntoldResolved(ctx, now.Add(-tellFor))
	if err == nil && len(over)+len(events) > 0 {
		var all []Event
		for _, p := range over {
			all = append(all, Event{Kind: EventResolved, Problem: *p})
		}
		all = append(all, events...)
		if e.Notify != nil {
			err = e.Notify(ctx, all)
		} else {
			var ids []int64
			for _, ev := range all {
				ids = append(ids, ev.Problem.ID)
			}
			err = e.st.MarkNotified(ctx, ids, now)
		}
	}
	if err != nil {
		e.log.Error("alerts: the database does not answer, notifications wait", "err", err)
	}
}

// noteReturns remembers since when a device that was down is not any more
// (what is behind it waits for its own next result, see afterParent).
func (e *Engine) noteReturns(devs []store.AlertDevice, now time.Time) {
	for i := range devs {
		d := &devs[i]
		if d.Status == store.StatusDown {
			e.down[d.ID] = true
			delete(e.back, d.ID)
		} else if e.down[d.ID] {
			delete(e.down, d.ID)
			e.back[d.ID] = d.StatusSince
		}
	}
	for id, t := range e.back {
		if now.Sub(t) > 3*time.Hour { // longer than two runs of any check
			delete(e.back, id)
		}
	}
}

// afterParent tells whether a problem is still the one of a device above
// that was down until now: the results behind it are from before its
// return. It holds until a newer result, at most for two runs.
func (e *Engine) afterParent(byID map[int64]*store.AlertDevice, c *condition, cs []*store.AlertCheck, p *store.Problem, now time.Time) bool {
	if c.log {
		return false // a message that came in is news
	}
	var back time.Time
	seen := map[int64]bool{c.device.ID: true}
	for a := byID[c.device.Parent]; a != nil && !seen[a.ID]; a = byID[a.Parent] {
		t, ok := e.back[a.ID]
		if !ok && p != nil && p.Suppressed == "dependency" {
			t = a.StatusSince // the server started meanwhile
		}
		if t.After(back) {
			back = t
		}
		seen[a.ID] = true
	}
	if back.IsZero() {
		return false
	}
	if c.check != nil {
		cs = []*store.AlertCheck{c.check}
	}
	var wait time.Duration
	for _, x := range cs {
		if x.Paused {
			continue
		}
		if x.LastRun != nil && x.LastRun.After(back) {
			return false
		}
		if w := twoRuns(x); wait == 0 || w < wait {
			wait = w
		}
	}
	return now.Sub(back) < wait
}

// interval is how often a check runs and when that was changed (zero: not
// since the server runs).
type interval struct {
	seconds int
	changed time.Time
}

// noteIntervals remembers the interval of every check.
func (e *Engine) noteIntervals(checks []store.AlertCheck, now time.Time) {
	m := make(map[int64]interval, len(checks))
	for i := range checks {
		c := &checks[i]
		x, known := e.intervals[c.ID]
		if known && x.seconds != c.IntervalS {
			x.changed = now
		}
		x.seconds = c.IntervalS
		m[c.ID] = x
	}
	e.intervals = m
}

// maxGap is how old the previous evaluation may be before the time between
// is taken for one in which nothing could come in.
const maxGap = 2 * time.Minute

// resume sets since when values could come in: from now on at the first
// evaluation, and again after a gap (the database was away, the machine was
// suspended). Wall-clock time: the monotonic one stands still in a
// suspended machine.
func (e *Engine) resume(now time.Time) {
	if e.lastDone.IsZero() || now.Round(0).Sub(e.lastDone) > maxGap || now.Before(e.started) {
		e.started = now
	}
}

// oneFailed logs a problem the database refused to write and returns the
// error: one of them must not stop the others and their notifications.
func (e *Engine) oneFailed(what, key string, err error) error {
	if store.RefusedOne(err) {
		e.log.Error("alerts: cannot "+what+" a problem", "key", key, "err", err)
	}
	return err
}

// match returns the conditions of one trigger on one device.
func (e *Engine) match(t *store.Trigger, d *store.AlertDevice, cs []*store.AlertCheck, now time.Time, open map[string]*store.Problem, seen map[string]bool, down []*store.Trigger) []*condition {
	var out []*condition
	switch t.Kind {
	case store.TriggerDeviceDown:
		if d.Status != store.StatusDown {
			break
		}
		cond := &condition{trigger: t, device: d, detail: downDetail(cs)}
		p := open[cond.key()]
		if p != nil && cond.detail == "" {
			cond.detail = p.Detail // no check tells right now (their collector is offline)
		}
		// an open problem goes on while the device is down, whatever the
		// clock says (it may have been set back)
		if p != nil || !allOld(d, cs, now) && now.Sub(d.StatusSince) >= time.Duration(t.ForS)*time.Second {
			out = append(out, cond)
		}
	case store.TriggerCheckDown:
		// the device-down problem says it all; problems already open stay
		// open while the device is down (when device-down waits longer,
		// they opened first: no "resolved" for checks that are still down)
		quiet := downSpeaks(down, time.Duration(t.ForS)*time.Second, d, now, open)
		for _, c := range cs {
			if c.Paused || !typeIn(t.CheckTypes, c.Type) || !checkIn(t, c) {
				continue
			}
			if c.Status == store.StatusUnknown {
				// no result: only a real "up" says that it is over
				cond := &condition{trigger: t, device: d, check: c}
				if p := open[cond.key()]; p != nil {
					cond.detail = p.Detail
					out = append(out, cond)
				}
				continue
			}
			if c.Status != store.StatusDown {
				continue
			}
			cond := &condition{trigger: t, device: d, check: c, detail: c.Name + ": " + c.LastText}
			// still down (again): an open problem goes on, whatever the time;
			// an old result of a collector that catches up opens none
			if open[cond.key()] != nil || !quiet && !old(c, now) && now.Sub(c.StatusSince) >= time.Duration(t.ForS)*time.Second {
				out = append(out, cond)
			}
		}
	case store.TriggerNoData:
		for _, c := range cs {
			if c.Paused || !typeIn(t.CheckTypes, c.Type) || !checkIn(t, c) {
				continue
			}
			last := c.StatusSince
			if c.LastRun != nil {
				last = *c.LastRun
			}
			// a check that runs less often than the trigger's time is not
			// silent between two of its runs
			wait := max(time.Duration(t.ForS)*time.Second, twoRuns(c))
			cond := &condition{trigger: t, device: d, check: c, detail: fmt.Sprintf("%s: no new value for %d min", c.Name, int(now.Sub(last).Minutes()))}
			isOpen := open[cond.key()] != nil
			// while the server or its database was away nothing could come
			// in: the time counts from its return (an open problem stays
			// open until a value comes, not "resolved" by a restart)
			if !isOpen && last.Before(e.started) {
				last = e.started
			}
			// a check that ran every hour until now is not silent by its
			// new interval of a minute
			if ch := e.intervals[c.ID].changed; !isOpen && last.Before(ch) {
				last = ch
			}
			if now.Sub(last) < wait || !isOpen && downSpeaks(down, wait, d, now, open) { // as for check-down
				continue
			}
			out = append(out, cond)
		}
	case store.TriggerMetric:
		for _, c := range cs {
			if c.Paused || !typeIn(t.CheckTypes, c.Type) || !checkIn(t, c) {
				continue
			}
			if old(c, now) { // says nothing about now
				out = append(out, asItIs(t, d, c, open)...)
				continue
			}
			v, ok := freshValue(c, t.Metric)
			if !ok {
				e.keepWaiting(t, d, c, now, seen)
				out = append(out, e.keepOpen(t, d, c, now, open)...)
				continue
			}
			if !(t.Op == ">" && v > t.Threshold || t.Op == "<" && v < t.Threshold) {
				continue
			}
			cond := &condition{trigger: t, device: d, check: c}
			k := cond.key()
			seen[k] = true
			e.still[k] = now
			first, ok := e.pending[k]
			if !ok {
				first = now
				e.pending[k] = now
			}
			// an open problem stays open while the value is still out of
			// range (also right after a restart, when nothing is pending)
			if open[k] == nil && now.Sub(first) < time.Duration(t.ForS)*time.Second {
				continue
			}
			unit := store.MetricUnit(c.Type, t.Metric, c.Params)
			cond.detail = fmt.Sprintf("%s: %s %s %s", c.Name, FormatValue(v, unit), t.Op, FormatValue(t.Threshold, unit))
			out = append(out, cond)
		}
	}
	return out
}

// freshValue is a check's value from a run that read the device (ok false:
// none). A port security check is down while a port is shut, with its
// counts; a run that could not read the device stores none.
func freshValue(c *store.AlertCheck, metric string) (v float64, ok bool) {
	v, ok = c.Values[metric]
	read := c.Status == store.StatusUp ||
		c.Status == store.StatusDown && (c.Type == store.CheckSNMPPortSec || c.Type == store.CheckPortSec)
	return v, ok && read && !math.IsNaN(v)
}

// keepWaiting: a run that failed in between does not start the waiting time
// of a value out of range anew.
func (e *Engine) keepWaiting(t *store.Trigger, d *store.AlertDevice, c *store.AlertCheck, now time.Time, seen map[string]bool) {
	k := (&condition{trigger: t, device: d, check: c}).key()
	if at, waits := e.still[k]; waits && now.Sub(at) < twoRuns(c) {
		seen[k] = true
	}
}

// missing is since when an up check gives no value for an open problem, and
// the evaluation that saw it last.
type missing struct{ since, seen time.Time }

// keepOpen keeps an open problem about a value as it is while its check has
// no fresh one (the check is down or unknown, or up but without the value: a
// rate needs two runs, also after a restart of the server): only a real
// value inside the limits resolves it. A value the check does not have, or
// did not give for two runs while it is up, ends the problem, so it cannot
// stay open forever; so do pausing or deleting the check, its device or the
// trigger (never matched then).
func (e *Engine) keepOpen(t *store.Trigger, d *store.AlertDevice, c *store.AlertCheck, now time.Time, open map[string]*store.Problem) []*condition {
	cond := &condition{trigger: t, device: d, check: c}
	p := open[cond.key()]
	if p == nil || !store.HasMetric(c.Type, t.Metric, c.Params) {
		return nil
	}
	if c.Status == store.StatusUp {
		k := cond.key()
		m, ok := e.missing[k]
		if !ok || m.since.Before(e.started) { // not counted while the server was away
			m.since = now
		}
		m.seen = now
		e.missing[k] = m
		if now.Sub(m.since) >= twoRuns(c) {
			return nil
		}
	}
	cond.detail = p.Detail
	return []*condition{cond}
}

// old tells that the last result is from longer ago than two runs: from the
// queue of a remote collector whose line was down.
func old(c *store.AlertCheck, now time.Time) bool {
	return c.Remote && c.LastRun != nil && now.Sub(*c.LastRun) > twoRuns(c)
}

// allOld tells that a device that is down is judged by old results only.
// When no check has a result now (their collector is offline again), it goes
// by the last ones: whether they were old already when they put the device
// down. What was down just before the line broke is down.
func allOld(d *store.AlertDevice, cs []*store.AlertCheck, now time.Time) bool {
	known, late, fresh := 0, 0, false
	for _, c := range cs {
		switch {
		case c.Paused:
		case c.Status != store.StatusUnknown:
			if !old(c, now) {
				return false
			}
			known++
		case old(c, d.StatusSince):
			late++
		case c.LastRun != nil:
			fresh = true
		}
	}
	return known > 0 || late > 0 && !fresh
}

// twoRuns is the time in which a check has run twice (with some slack for
// a slow answer): one missed run is not a loss of data yet.
func twoRuns(c *store.AlertCheck) time.Duration {
	return time.Duration(2*c.IntervalS+30) * time.Second
}

// downSpeaks reports whether a device-down problem speaks for a down
// device, so a check-down or no-data trigger that waits this long keeps
// quiet on it: an enabled device-down trigger covers the device and has
// opened its problem (it is open or its time has passed; maintenance and a
// down parent suppress it the same way as the other problems, being the
// same device) or will open it no later than the other trigger would open
// its own.
// Without such a trigger the checks are told about themselves.
func downSpeaks(down []*store.Trigger, wait time.Duration, d *store.AlertDevice, now time.Time, open map[string]*store.Problem) bool {
	if d.Status != store.StatusDown {
		return false
	}
	for _, dt := range down {
		if (dt.DeviceID != 0 && dt.DeviceID != d.ID) || (dt.GroupID != 0 && dt.GroupID != d.GroupID) {
			continue
		}
		if forS := time.Duration(dt.ForS) * time.Second; now.Sub(d.StatusSince) >= forS || forS <= wait || open[(&condition{trigger: dt, device: d}).key()] != nil {
			return true
		}
	}
	return false
}

// Log triggers read at most this many messages each (shared out over their
// devices, at least logPerDeviceMin and at most logPerDeviceMax each).
const (
	logTriggerRows  = 20000
	logPerDeviceMin = 20
	logPerDeviceMax = 1000
)

// logsFor reads the messages a log trigger looks at: those of each device
// in its scope within its own window, up to its level and of its sources.
// Every device gets its own share, so a busy one cannot hide another's.
func (e *Engine) logsFor(ctx context.Context, t *store.Trigger, devs []store.AlertDevice, now time.Time) (map[int64][]*store.LogMessage, error) {
	window := time.Duration(t.ForS) * time.Second
	if window <= 0 {
		return nil, nil
	}
	var ids []int64
	for i := range devs {
		d := &devs[i]
		if d.Paused || (t.DeviceID != 0 && t.DeviceID != d.ID) || (t.GroupID != 0 && t.GroupID != d.GroupID) {
			continue
		}
		ids = append(ids, d.ID)
	}
	if len(ids) == 0 {
		return nil, nil
	}
	per := min(max(logTriggerRows/len(ids), logPerDeviceMin), logPerDeviceMax)
	level := int(t.Threshold)
	if level < 0 || level > 7 {
		level = 7
	}
	since := now.Add(-window)
	// the pattern goes into the query, before the per-device limit, so a
	// busy device's other messages cannot push a matching one out;
	// matchLog still decides on what comes back
	match, ok := logSQLMatch(t.Metric)
	if !ok {
		return e.st.RecentLogs(ctx, ids, since, level, t.CheckTypes, per)
	}
	ms, err := e.st.RecentLogsMatching(ctx, ids, since, level, t.CheckTypes, per, match)
	if match.Regex != "" && store.IsLogRegexError(err) {
		// valid in Go, not in PostgreSQL: this pattern is matched in Go
		// only from now on (within the newest messages, as before)
		patMu.Lock()
		pgRefused[t.Metric] = true
		patMu.Unlock()
		e.log.Warn("alerts: PostgreSQL cannot run this log pattern, it is matched on the newest messages only", "trigger", t.Name, "pattern", t.Metric, "err", err)
		return e.st.RecentLogs(ctx, ids, since, level, t.CheckTypes, per)
	}
	return ms, err
}

// checkIn: a trigger for one check only matches that check.
func checkIn(t *store.Trigger, c *store.AlertCheck) bool { return t.CheckID == 0 || t.CheckID == c.ID }

func typeIn(types []string, t string) bool {
	if len(types) == 0 {
		return true
	}
	for _, x := range types {
		if x == t {
			return true
		}
	}
	return false
}

func downDetail(cs []*store.AlertCheck) string {
	var parts []string
	for _, c := range cs {
		if !c.Paused && c.Status == store.StatusDown {
			parts = append(parts, c.Name+": "+c.LastText)
		}
		if len(parts) == 3 {
			parts = append(parts, "…")
			break
		}
	}
	return strings.Join(parts, "; ")
}

// inMaintenance reports whether a window holds the device now, and since
// when.
func inMaintenance(ms []*store.Maintenance, d *store.AlertDevice, now time.Time) (from time.Time, ok bool) {
	for _, m := range ms {
		if !m.Covers(d.ID, d.GroupID) || !m.Active(now) {
			continue
		}
		if f, _, _ := m.Window(now); !ok || f.Before(from) {
			from, ok = f, true
		}
	}
	return from, ok
}

// parentDown reports whether a device above this one is down.
func parentDown(byID map[int64]*store.AlertDevice, d *store.AlertDevice) bool {
	seen := map[int64]bool{d.ID: true}
	for p := byID[d.Parent]; p != nil && !seen[p.ID]; p = byID[p.Parent] {
		if p.Status == store.StatusDown {
			return true
		}
		seen[p.ID] = true
	}
	return false
}

// FormatValue writes a value with its unit for a person.
func FormatValue(v float64, unit string) string {
	switch unit {
	case "%":
		return strconv.FormatFloat(round(v), 'f', -1, 64) + "%"
	case "bit/s":
		u := []string{"bit/s", "kbit/s", "Mbit/s", "Gbit/s", "Tbit/s"}
		i := 0
		for math.Abs(v) >= 1000 && i < len(u)-1 {
			v /= 1000
			i++
		}
		return strconv.FormatFloat(round(v), 'f', -1, 64) + " " + u[i]
	case "B":
		u := []string{"B", "KiB", "MiB", "GiB", "TiB", "PiB"}
		i := 0
		for math.Abs(v) >= 1024 && i < len(u)-1 {
			v /= 1024
			i++
		}
		return strconv.FormatFloat(round(v), 'f', -1, 64) + " " + u[i]
	case "":
		return strconv.FormatFloat(round(v), 'f', -1, 64)
	}
	return strconv.FormatFloat(round(v), 'f', -1, 64) + " " + unit
}

func round(v float64) float64 {
	if math.Abs(v) >= 100 {
		return math.Round(v)
	}
	return math.Round(v*100) / 100
}

// matchHA returns the HA groups that run on fewer members than they have:
// some member devices down, not all (all down is the devices' own problem).
// The problem belongs to the first member that is down.
func (e *Engine) matchHA(ctx context.Context, t *store.Trigger, byID map[int64]*store.AlertDevice, now time.Time, open map[string]*store.Problem, seen map[string]bool) []*condition {
	var out []*condition
	groups, err := e.st.HAGroups(ctx)
	if err != nil {
		// nothing is known now: what is open stays open, what waits goes on
		e.log.Warn("alerts: HA groups not read", "err", err)
		prefix := "t" + strconv.FormatInt(t.ID, 10) + ":ha"
		for k := range e.pending {
			if strings.HasPrefix(k, prefix) {
				seen[k] = true
			}
		}
		for k, p := range open {
			id, ok := strings.CutPrefix(k, prefix)
			ha, err := strconv.ParseInt(id, 10, 64)
			if d := byID[p.DeviceID]; ok && err == nil && d != nil {
				out = append(out, &condition{trigger: t, device: d, ha: ha, detail: p.Detail})
			}
		}
		return out
	}
	for _, g := range groups {
		var down, up, unknown []*store.AlertDevice
		scoped := t.DeviceID == 0 && t.GroupID == 0
		for _, id := range g.Members {
			d := byID[id]
			if d == nil || d.Paused {
				continue
			}
			if t.DeviceID == d.ID || (t.GroupID != 0 && t.GroupID == d.GroupID) {
				scoped = true
			}
			switch d.Status {
			case store.StatusDown:
				down = append(down, d)
			case store.StatusUnknown:
				unknown = append(unknown, d)
			default:
				up = append(up, d)
			}
		}
		if !scoped || len(down) == 0 || len(up)+len(unknown) == 0 {
			continue
		}
		c := &condition{trigger: t, device: down[0], ha: g.ID}
		k := c.key()
		seen[k] = true
		first, ok := e.pending[k]
		if !ok {
			first = now
			e.pending[k] = now
		}
		if open[k] == nil && now.Sub(first) < time.Duration(t.ForS)*time.Second {
			continue
		}
		name := g.Name
		if name == "" {
			name = g.Map
		}
		c.detail = name + ": " + deviceNames(down) + " down"
		if len(up) > 0 {
			c.detail += ", " + deviceNames(up) + " still up"
		}
		if len(unknown) > 0 {
			c.detail += ", " + deviceNames(unknown) + " unknown"
		}
		out = append(out, c)
	}
	return out
}

func deviceNames(ds []*store.AlertDevice) string {
	names := make([]string, len(ds))
	for i, d := range ds {
		names[i] = d.Name
	}
	return strings.Join(names, ", ")
}

// matchLog: the newest message of a device that a log trigger looks for,
// within its window; the problem stays open while such messages keep coming.
func matchLog(t *store.Trigger, d *store.AlertDevice, ms []*store.LogMessage, now time.Time) *condition {
	re := logPattern(t.Metric)
	for _, m := range ms { // newest first
		if now.Sub(m.At) > time.Duration(t.ForS)*time.Second {
			break
		}
		if m.Severity > int(t.Threshold) || (len(t.CheckTypes) > 0 && !typeIn(t.CheckTypes, m.Kind)) {
			continue
		}
		text := m.Tag + " " + m.Message
		if re != nil && re.MatchString(text) || re == nil && strings.Contains(strings.ToLower(text), strings.ToLower(t.Metric)) {
			return &condition{trigger: t, device: d, detail: textcut.Short(m.Message, 300), log: true}
		}
	}
	return nil
}

var (
	patMu    sync.Mutex
	patCache = map[string]*regexp.Regexp{}
)

// logPattern is the regular expression of a pattern written as /…/ (nil:
// look for the text itself).
func logPattern(p string) *regexp.Regexp {
	if len(p) < 3 || p[0] != '/' || p[len(p)-1] != '/' {
		return nil
	}
	patMu.Lock()
	defer patMu.Unlock()
	if re, ok := patCache[p]; ok {
		return re
	}
	re, err := regexp.Compile("(?i)" + p[1:len(p)-1])
	if err != nil {
		re = regexp.MustCompile(regexp.QuoteMeta(p))
	}
	patCache[p] = re
	return re
}

// pgRefused: /regex/ patterns PostgreSQL refused (guarded by patMu).
var pgRefused = map[string]bool{}

// logSQLMatch is the condition the database applies for a log pattern
// before its per-device limit; it may let through more than matchLog
// accepts, never less. Plain text: contains, case ignored. A /regex/ that Go
// cannot compile is matched as the literal text (as logPattern does). A Go
// regular expression goes to PostgreSQL only when it holds nothing whose
// meaning differs between the two dialects (\b is a backspace in
// PostgreSQL, \1 a back reference, (?…) flags and groups differ); else, or
// once PostgreSQL refused it, false: no condition in the query.
func logSQLMatch(p string) (store.LogMatch, bool) {
	if strings.TrimSpace(p) == "" {
		return store.LogMatch{}, false
	}
	if len(p) < 3 || p[0] != '/' || p[len(p)-1] != '/' {
		return store.LogMatch{Text: p}, true
	}
	body := p[1 : len(p)-1]
	if _, err := regexp.Compile("(?i)" + body); err != nil {
		return store.LogMatch{Text: p}, true
	}
	patMu.Lock()
	refused := pgRefused[p]
	patMu.Unlock()
	if refused || !pgSameRegex(body) {
		return store.LogMatch{}, false
	}
	return store.LogMatch{Regex: body}, true
}

// pgSameRegex: the (Go-valid) regular expression means the same to
// PostgreSQL's ~* (or matches more there): escapes are only of punctuation
// or classes and characters both read alike (\d \s \w \n \t …), and no
// (?…) but (?:…).
func pgSameRegex(re string) bool {
	// classes are ASCII in Go and wider in PostgreSQL: fine as they are,
	// not negated (\D \S \W, [^[:alpha:]] would match less there)
	if strings.Contains(re, "[^") && strings.Contains(re, "[:") {
		return false
	}
	for i := 0; i < len(re); i++ {
		switch re[i] {
		case '\\':
			if i+1 >= len(re) {
				return false
			}
			i++
			c := re[i]
			alnum := c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
			if alnum && !strings.ContainsRune("dswntrfA", rune(c)) {
				return false
			}
			if c >= 0x80 {
				return false
			}
		case '(':
			if i+1 < len(re) && re[i+1] == '?' && (i+2 >= len(re) || re[i+2] != ':') {
				return false
			}
		}
	}
	return true
}
