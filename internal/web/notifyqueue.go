package web

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/textproto"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/max-zit/watchzit/internal/alert"
	"github.com/max-zit/watchzit/internal/safe"
	"github.com/max-zit/watchzit/internal/store"
)

// Every channel has a queue in the database (notify_queue). One goroutine
// per channel sends it in order, so "resolved" never overtakes its
// "problem", and ends when it is empty. What a restart leaves in a queue is
// sent after the start.

// notifyPart is how many events go into one message; a longer list goes
// out in several parts.
const notifyPart = 50

const (
	noticeRead  = 2000             // events of a queue looked at in one go
	noticeEnd   = 24 * time.Hour   // older ones are not sent any more
	noticeAgain = 15 * time.Minute // between the tries after those of NotifyRetry
	noticePause = 15 * time.Second // before the queue is read again after a database error
)

// defaultNotifyRetry are the pauses before the next tries of a failed
// delivery.
var defaultNotifyRetry = []time.Duration{30 * time.Second, 2 * time.Minute, 10 * time.Minute}

// outbox is what runs for the queues.
type outbox struct {
	decide sync.Mutex // from reading what was told until the queue has the new events

	mu   sync.Mutex
	runs map[int64]chan struct{} // channels that are being sent to; a value wakes one from its pause
}

// notice is an event for the queue of a channel (its link is added when it
// is sent).
func notice(channel int64, e alert.Event) store.Notice {
	b, _ := json.Marshal(toNotifyEvent(e, "")) // plain fields: cannot fail
	return store.Notice{ChannelID: channel, ProblemID: e.Problem.ID, Resolved: e.Kind == alert.EventResolved, Event: b}
}

// queue stores events and starts sending them; told are the problems the
// alert engine need not tell again.
func (s *Server) queue(ctx context.Context, list []store.Notice, told []int64) error {
	if len(list)+len(told) == 0 {
		return nil
	}
	if err := s.store.QueueNotices(ctx, list, told, s.now()); err != nil {
		return err
	}
	for _, n := range list {
		s.sendQueue(n.ChannelID)
	}
	return nil
}

// resumeNotices sends what waits in the queues (after a start).
func (s *Server) resumeNotices(ctx context.Context) {
	ids, err := s.store.NoticeChannels(ctx)
	if err != nil {
		s.log.Error("notifications: the queues cannot be read", "err", err)
		return
	}
	for _, id := range ids {
		s.sendQueue(id)
	}
}

// sendQueue makes sure that the queue of a channel is being sent and looked
// at now.
func (s *Server) sendQueue(channel int64) {
	s.out.mu.Lock()
	defer s.out.mu.Unlock()
	if wake, ok := s.out.runs[channel]; ok {
		select {
		case wake <- struct{}{}:
		default:
		}
		return
	}
	if s.out.runs == nil {
		s.out.runs = map[int64]chan struct{}{}
	}
	wake := make(chan struct{}, 1)
	s.out.runs[channel] = wake
	life := s.life
	if life == nil {
		life = context.Background()
	}
	s.wg.Add(1)
	go func() { // #nosec G118 -- delivery outlives the evaluation; own timeouts
		defer s.wg.Done()
		defer func() {
			if r := recover(); r != nil { // the queue is looked at again in a minute
				safe.Log(s.log, "sending notifications", r)
				s.out.mu.Lock()
				delete(s.out.runs, channel)
				s.out.mu.Unlock()
			}
		}()
		q := &sending{channel: channel, tries: map[int64]try{}, got: toldTo{}}
		stopped := false
		for {
			if life.Err() != nil && len(q.sent) == 0 { // what is left is sent after the next start
				s.out.mu.Lock()
				delete(s.out.runs, channel)
				s.out.mu.Unlock()
				return
			}
			wait, left := s.sendNext(q)
			if wait > 0 {
				t := time.NewTimer(wait)
				select {
				case <-life.Done(): // the rest is sent after the next start
					stopped, left = true, false
				case <-wake:
				case <-t.C:
				}
				t.Stop()
			}
			if left {
				continue
			}
			s.out.mu.Lock()
			if !stopped && len(wake) > 0 { // something came at this moment
				<-wake
				s.out.mu.Unlock()
				continue
			}
			delete(s.out.runs, channel)
			s.out.mu.Unlock()
			return
		}
	}()
}

// sending is the state of a queue while it is sent.
type sending struct {
	channel int64
	tries   map[int64]try // by event, only those that failed
	sent    []int64       // went out, but the database does not know it yet
	got     toldTo        // who has them already (SMS, email)
	part    int           // 0, or how many go into one message after a longer one was refused
}

type try struct {
	n    int
	next time.Time
}

// sendNext does the next step for a queue: it sends one part, or says how
// long to wait before the next step. left is false when nothing waits.
//
// A failed event is tried again after each pause of NotifyRetry, and one
// about a problem then every noticeAgain until noticeEnd. A new
// event does not wait for that: it is tried at once, behind the older ones
// (their count of tries stays), so a channel that works again is told
// without delay.
func (s *Server) sendNext(q *sending) (wait time.Duration, left bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	failed := func(err error) (time.Duration, bool) {
		s.log.Error("notifications: the queue waits for the database", "channel", q.channel, "err", err)
		return noticePause, true
	}
	if len(q.sent) > 0 { // before anything else: it must not go out twice
		if err := s.store.NoticesSent(ctx, q.sent, s.now()); err != nil {
			return failed(err)
		}
		for _, id := range q.sent {
			delete(q.got, id)
			delete(q.tries, id)
		}
		q.sent = nil
		return 0, true // (the server may stop now)
	}
	list, err := s.store.Notices(ctx, q.channel, noticeRead)
	if err != nil {
		return failed(err)
	}
	if len(list) == 0 {
		return 0, false
	}
	c, err := s.channelNow(ctx, q.channel)
	if err != nil {
		return failed(err)
	}
	list, drop, err := s.stillNews(ctx, q, c, list)
	if err != nil {
		return failed(err)
	}
	if err := s.store.DropNotices(ctx, drop); err != nil {
		return failed(err)
	}
	for _, id := range drop {
		delete(q.got, id)
	}
	if len(list) == 0 {
		return 0, true
	}

	// timers run on the real clock, also after the server's was changed
	now := time.Now()
	var next time.Time
	for _, x := range list {
		if t := q.tries[x.ID].next; next.IsZero() || t.Before(next) {
			next = t
		}
		if next.IsZero() {
			break // a new one
		}
	}
	if wait := next.Sub(now); wait > 0 {
		return wait, true
	}

	n, err := s.readNotifySettings(ctx)
	if err != nil {
		return failed(err)
	}
	most := notifyPart
	if q.part > 0 {
		most = q.part
	}
	// events that some recipients have wait for the others on their own: the
	// next ones do not stand behind them
	var part []store.Notice
	for _, x := range list {
		if len(part) == most {
			break
		}
		if !q.tries[x.ID].next.After(now) || !q.got.any([]int64{x.ID}) {
			part = append(part, x)
		}
	}
	var evs []notifyEvent
	var ids, readable []int64
	for _, x := range part {
		ids = append(ids, x.ID)
		var e notifyEvent
		if err := json.Unmarshal(x.Event, &e); err != nil {
			s.log.Error("notifications: an event cannot be read", "channel", c.Name, "err", err)
			continue
		}
		if n.ConsoleURL != "" {
			e.URL = n.ConsoleURL + "/devices/" + strconv.FormatInt(e.DeviceID, 10)
		}
		evs, readable = append(evs, e), append(readable, x.ID)
	}
	if k := fitting(c.Kind, orDefault(n.Lang, "en"), evs); k < len(evs) {
		evs, readable = evs[:k], readable[:k]
		ids = ids[:slices.Index(ids, readable[k-1])+1]
	}
	if len(evs) > 0 {
		dctx, done := context.WithTimeout(context.Background(), 60*time.Second)
		switch c.Kind {
		case store.ChannelTwilio:
			var target, secret string
			if target, secret, err = s.channelKeys(c); err == nil {
				err = s.deliverSMS(dctx, target, secret, orDefault(n.Lang, "en"), evs, q.got, readable)
			}
		case store.ChannelEmail:
			var to []string
			if to, err = parseRecipients(c.Target); err == nil {
				err = s.deliverMail(dctx, n, orDefault(n.Lang, "en"), to, evs, q.got, readable)
			}
		default:
			err = s.deliver(dctx, c, n, evs)
		}
		done()
	}
	rctx, done := context.WithTimeout(context.Background(), 10*time.Second)
	defer done()
	_ = s.store.ChannelResult(rctx, c.ID, s.now(), err) // (also that some recipients were refused)
	err = wentOut(err)
	if err == nil {
		q.sent, q.part = ids, 0 // recorded by the next step
		return 0, true
	}
	// a message the service does not take as it is (too long): fewer events
	kind := failureOf(err)
	if kind == refusedText && len(evs) > 1 {
		q.part = len(evs) / 2
		return 0, true
	}

	retry := defaultNotifyRetry
	if s.NotifyRetry != nil {
		retry = s.NotifyRetry
	}
	// the channel failed for all that is due, not only for this part
	// (some recipients have this part: for this part only)
	var over, partly []int64
	tries, waits := 0, 0
	some := q.got.any(ids)
	for _, x := range list {
		t := q.tries[x.ID]
		if t.next.After(now) || some && !slices.Contains(ids, x.ID) {
			continue
		}
		t.n++
		switch {
		case t.n <= len(retry):
			t.next = time.Now().Add(retry[t.n-1])
		case q.got.any([]int64{x.ID}):
			// some have it: one bad number or mailbox must not hold up the
			// others' next messages
			partly = append(partly, x.ID)
		case kind == refusedText && x.ID != ids[0]:
			t = try{} // only the first one was refused: the others go now
		case kind == unreachableNow && x.ProblemID != 0 && (s.NotifyRetry == nil || s.NotifyAgain > 0):
			// about a real problem (the internet line may be down): slower,
			// until it is a day old
			if t.n == len(retry)+1 {
				waits++
			}
			t.next = time.Now().Add(cmp.Or(s.NotifyAgain, noticeAgain))
		default:
			over, tries = append(over, x.ID), max(tries, t.n)
			t.next = time.Now().Add(noticePause) // should the database not answer below
		}
		q.tries[x.ID] = t
	}
	if waits > 0 {
		_ = s.store.Audit(rctx, "-", "server", "notify.failed", "channel:"+strconv.FormatInt(c.ID, 10),
			"notification to "+c.Name+" failed "+strconv.Itoa(len(retry)+1)+" times and is tried on for a day: "+err.Error())
	}
	if len(partly) > 0 {
		q.sent = partly // recorded by the next step
		s.log.Warn("notification not told to everybody", "channel", c.Name, "events", len(partly), "err", err)
		_ = s.store.Audit(rctx, "-", "server", "notify.failed", "channel:"+strconv.FormatInt(c.ID, 10),
			"notification to "+c.Name+" did not reach everybody: "+err.Error())
	}
	if len(over) == 0 {
		s.log.Warn("notification failed, trying again", "channel", c.Name, "err", err)
		return 0, true
	}
	s.log.Warn("notification failed, not tried again", "channel", c.Name, "events", len(over), "tries", tries, "err", err)
	if derr := s.store.DropNotices(rctx, over); derr != nil {
		return failed(derr)
	}
	for _, id := range over {
		delete(q.tries, id)
		delete(q.got, id)
	}
	_ = s.store.Audit(rctx, "-", "server", "notify.failed", "channel:"+strconv.FormatInt(c.ID, 10),
		"notification to "+c.Name+" failed "+strconv.Itoa(tries)+" times: "+err.Error())
	return 0, true
}

// Why a delivery failed.
type failure int

const (
	unreachableNow failure = iota // no answer, or the service cannot now: later
	refusedText                   // the service does not take this message
	misconfigured                 // wrong key, address or recipients: a person has to look
)

func failureOf(err error) failure {
	var a *channelAnswer
	if errors.As(err, &a) {
		switch a.code {
		case http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity:
			return refusedText
		case http.StatusRequestTimeout, http.StatusTooManyRequests:
			return unreachableNow
		}
		if a.code >= 300 && a.code < 500 {
			return misconfigured
		}
		return unreachableNow
	}
	var m *textproto.Error
	if errors.As(err, &m) && m.Code >= 500 {
		return misconfigured
	}
	return unreachableNow
}

// channelNow loads a channel (nil: removed or switched off).
func (s *Server) channelNow(ctx context.Context, id int64) (*store.Channel, error) {
	chans, err := s.store.Channels(ctx)
	if err != nil {
		return nil, err
	}
	for _, c := range chans {
		if c.ID == id && c.Enabled {
			return c, nil
		}
	}
	return nil, nil
}

// stillNews parts the events that are still worth sending from those to
// drop: all of a channel that is gone or off, those that waited for a day,
// and a "problem" that had to wait and is over meanwhile (late, it would
// only confuse; its "resolved" says when it was).
func (s *Server) stillNews(ctx context.Context, q *sending, c *store.Channel, list []store.Notice) (keep []store.Notice, drop []int64, err error) {
	now := s.now()
	var ask []int64
	late := map[int64]bool{}
	for _, x := range list {
		if x.ProblemID != 0 && !x.Resolved && (q.tries[x.ID].n > 0 || now.Sub(x.CreatedAt) > time.Minute) {
			late[x.ID] = true
			ask = append(ask, x.ProblemID)
		}
	}
	open, err := s.store.OpenProblemIDs(ctx, ask)
	if err != nil {
		return nil, nil, err
	}
	old := 0
	for _, x := range list {
		switch {
		case c != nil && now.Sub(x.CreatedAt) > noticeEnd:
			old++
			drop = append(drop, x.ID)
		case c == nil, late[x.ID] && !open[x.ProblemID]:
			drop = append(drop, x.ID)
		default:
			keep = append(keep, x)
		}
	}
	if old > 0 {
		s.log.Warn("notifications waited too long and are not sent", "channel", c.Name, "events", old)
	}
	return keep, drop, nil
}
