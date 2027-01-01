package web

import (
	"context"
	"time"

	"github.com/max-zit/watchzit/internal/alert"
	"github.com/max-zit/watchzit/internal/store"
)

// RunEscalation tells waiting and on-call channels about open problems once
// a minute (see Escalate).
func (s *Server) RunEscalation(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	s.resumeNotices(ctx) // what a stopped server left
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := s.Escalate(ctx); err != nil {
				s.log.Error("escalation", "err", err)
			}
			s.resumeNotices(ctx)
		}
	}
}

// Escalate sends open problems to the channels that wait, repeat or keep
// hours of duty: a problem goes to such a channel when it has been open for
// the channel's delay (and is not acknowledged, unless the channel wants
// those too) while the channel is on duty, and again every repeat interval.
func (s *Server) Escalate(ctx context.Context) error {
	s.out.decide.Lock()
	defer s.out.decide.Unlock()
	chans, err := s.store.Channels(ctx)
	if err != nil {
		return err
	}
	var esc []*store.Channel
	for _, c := range chans {
		if c.Enabled && c.Escalates() {
			esc = append(esc, c)
		}
	}
	if len(esc) == 0 {
		return nil
	}
	open, err := s.store.OpenProblems(ctx) // all of them, not a page
	if err != nil {
		return err
	}
	sent, err := s.store.Sent(ctx, s.now())
	if err != nil {
		return err
	}
	now := s.now()
	planned, err := s.store.PlannedTimes(ctx, now)
	if err != nil {
		return err
	}
	var list []store.Notice
	for _, c := range esc {
		if !c.OnDuty(now) {
			continue
		}
		for _, p := range open {
			if p.Suppressed != "" || store.SeverityRank(p.Severity) < store.SeverityRank(c.MinSeverity) || (c.SkipAcked && p.AckAt != nil) {
				continue
			}
			if now.Sub(p.StartedAt) < time.Duration(c.DelayMin)*time.Minute {
				continue
			}
			last, told := sent[c.ID][p.ID]
			switch {
			case last.Queued:
				continue // still on its way
			case !told && newsFor(p, planned[p.ID], now) > 7*24*time.Hour:
				continue // older problems are not news any more
			case told && (c.RepeatMin == 0 || now.Sub(last.At) < time.Duration(c.RepeatMin)*time.Minute):
				continue
			}
			list = append(list, notice(c.ID, alert.Event{Kind: alert.EventProblem, Problem: *p}))
		}
	}
	return s.queue(ctx, list, nil)
}

// newsFor is how long a problem could have been told: not while it was in
// maintenance, and not before it was told to anyone (until then it was
// suppressed).
func newsFor(p *store.Problem, planned time.Duration, now time.Time) time.Duration {
	d := now.Sub(p.StartedAt) - planned
	if p.NotifiedAt != nil {
		d = min(d, now.Sub(*p.NotifiedAt))
	}
	return d
}
