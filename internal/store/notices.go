package store

import (
	"context"
	"time"
)

// ---- messages waiting for notification channels

// Notice is an event that waits to be sent to a channel.
type Notice struct {
	ID        int64
	ChannelID int64
	ProblemID int64  // 0: about no stored problem
	Resolved  bool   // the problem ended (else: it is on)
	Event     []byte // JSON
	CreatedAt time.Time
}

// markTold: the notifier took the problems over ("problem" or "resolved").
const markTold = `UPDATE problems SET notified_at=COALESCE(notified_at, $2), resolve_untold=false WHERE id = ANY($1)`

// MarkNotified records that problems (or that they are resolved) were told.
func (s *Store) MarkNotified(ctx context.Context, ids []int64, at time.Time) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := s.db.Exec(ctx, markTold, ids, at)
	return err
}

// QueueNotices puts events at the end of the queues of their channels and
// marks the problems as told, both or none. An event that waits already is
// not queued again.
func (s *Store) QueueNotices(ctx context.Context, ns []Notice, told []int64, at time.Time) error {
	ch, prob, res, ev := []int64{}, []int64{}, []bool{}, []string{}
	for _, n := range ns {
		ch, prob, res, ev = append(ch, n.ChannelID), append(prob, max(n.ProblemID, 0)), append(res, n.Resolved), append(ev, string(n.Event))
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if len(ns) > 0 {
		// a channel removed at this moment needs nothing any more
		if _, err := tx.Exec(ctx, `INSERT INTO notify_queue(channel_id, problem_id, resolved, event, created_at)
			SELECT q.ch, NULLIF(q.prob, 0), q.res, q.ev::json, $5
			FROM unnest($1::bigint[], $2::bigint[], $3::boolean[], $4::text[]) WITH ORDINALITY AS q(ch, prob, res, ev, n)
			WHERE EXISTS (SELECT 1 FROM notify_channels c WHERE c.id = q.ch) ORDER BY q.n
			ON CONFLICT DO NOTHING`, ch, prob, res, ev, at); err != nil {
			return err
		}
	}
	if len(told) > 0 {
		if _, err := tx.Exec(ctx, markTold, told, at); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// Notices are the oldest events waiting for a channel, in order.
func (s *Store) Notices(ctx context.Context, channelID int64, limit int) ([]Notice, error) {
	rows, err := s.db.Query(ctx, `SELECT id, channel_id, COALESCE(problem_id, 0), resolved, event::text, created_at FROM notify_queue WHERE channel_id=$1 ORDER BY id LIMIT $2`, channelID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Notice
	for rows.Next() {
		var n Notice
		var ev string
		if err := rows.Scan(&n.ID, &n.ChannelID, &n.ProblemID, &n.Resolved, &ev, &n.CreatedAt); err != nil {
			return nil, err
		}
		n.Event = []byte(ev)
		out = append(out, n)
	}
	return out, rows.Err()
}

// NoticeChannels are the channels with waiting events.
func (s *Store) NoticeChannels(ctx context.Context) ([]int64, error) {
	rows, err := s.db.Query(ctx, `SELECT DISTINCT channel_id FROM notify_queue`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// NoticesSent takes events that went out off the queue and records which
// problems their channel was told about, both in one step.
func (s *Store) NoticesSent(ctx context.Context, ids []int64, at time.Time) error {
	_, err := s.db.Exec(ctx, `WITH gone AS (DELETE FROM notify_queue WHERE id = ANY($1) RETURNING channel_id, problem_id, resolved)
		INSERT INTO channel_sent(problem_id, channel_id, sent_at)
		SELECT g.problem_id, g.channel_id, $2 FROM gone g JOIN problems p ON p.id = g.problem_id WHERE NOT g.resolved
		ON CONFLICT (problem_id, channel_id) DO UPDATE SET sent_at=EXCLUDED.sent_at, times=channel_sent.times+1`, ids, at)
	return err
}

// DropNotices takes events off the queue that are not sent any more.
func (s *Store) DropNotices(ctx context.Context, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := s.db.Exec(ctx, `DELETE FROM notify_queue WHERE id = ANY($1)`, ids)
	return err
}

// Told is when a channel was last told about a problem.
type Told struct {
	At     time.Time
	Queued bool // a message about it is still on its way
}

// Sent returns what each channel was told about open and lately resolved
// problems (channel ID → problem ID); a message that waits in the queue
// counts as told.
func (s *Store) Sent(ctx context.Context, now time.Time) (map[int64]map[int64]Told, error) {
	rows, err := s.db.Query(ctx, `SELECT cs.channel_id, cs.problem_id, cs.sent_at, false FROM channel_sent cs JOIN problems p ON p.id=cs.problem_id
			WHERE p.resolved_at IS NULL OR p.resolved_at > $1::timestamptz - interval '1 day'
		UNION ALL SELECT channel_id, problem_id, created_at, true FROM notify_queue WHERE problem_id IS NOT NULL AND NOT resolved ORDER BY 4`, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]map[int64]Told{}
	for rows.Next() {
		var ch, p int64
		var t Told
		if err := rows.Scan(&ch, &p, &t.At, &t.Queued); err != nil {
			return nil, err
		}
		if out[ch] == nil {
			out[ch] = map[int64]Told{}
		}
		out[ch][p] = t // a queued one comes last
	}
	return out, rows.Err()
}

// UntoldResolved are the problems that were told and resolved after the
// given time without anybody hearing that they are over, in that order.
func (s *Store) UntoldResolved(ctx context.Context, after time.Time) ([]*Problem, error) {
	rows, err := s.db.Query(ctx, `SELECT `+problemCols+` FROM problems p JOIN devices d ON d.id=p.device_id LEFT JOIN checks c ON c.id=p.check_id
		WHERE p.resolve_untold AND p.resolved_at > $1 ORDER BY p.resolved_at, p.id`, after)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Problem
	for rows.Next() {
		p, err := scanProblem(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
