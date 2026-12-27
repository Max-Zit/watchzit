package store

import (
	"context"
	"slices"
	"time"
)

// AvailabilityRow is one device in an availability report.
type AvailabilityRow struct {
	DeviceID  int64
	Name      string
	Group     string
	Address   string
	Kind      string
	CreatedAt time.Time
	Watched   bool          // an enabled "device down" trigger covers it (else its downtime is not recorded)
	Down      time.Duration // unplanned: "device down" problems, also when unreachable
	Planned   time.Duration // device down during maintenance
	Problems  int           // problems that started in the period
	PingRTT   int32         // the series of its ping time (0 = none)
}

// Availability measures devices over a period from their "device down"
// problems (without a check; HA-group and log problems do not count).
// Several triggers can report the same outage: that time counts once.
func (s *Store) Availability(ctx context.Context, from, to time.Time, groupID int64) ([]AvailabilityRow, error) {
	down, err := s.outages(ctx, from, to, groupID)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.Query(ctx, `SELECT d.id, d.name, COALESCE(g.name,''), d.address, d.kind, d.created_at,
		EXISTS(SELECT 1 FROM triggers t WHERE t.enabled AND t.kind='device_down' AND (t.device_id IS NULL OR t.device_id=d.id) AND (t.group_id IS NULL OR t.group_id=d.group_id)),
		count(p.id) FILTER (WHERE p.started_at >= $1),
		COALESCE((SELECT s.id FROM series s JOIN checks c ON c.id=s.check_id WHERE c.device_id=d.id AND c.type='icmp' AND s.metric='rtt_ms' ORDER BY c.id LIMIT 1),0)
		FROM devices d LEFT JOIN device_groups g ON g.id=d.group_id
		LEFT JOIN problems p ON p.device_id=d.id AND p.started_at < $2 AND COALESCE(p.resolved_at,$2) > $1
		WHERE ($3::bigint = 0 OR d.group_id = $3) AND d.created_at <= $2
		GROUP BY d.id, g.name ORDER BY lower(d.name)`, from, to, groupID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AvailabilityRow
	for rows.Next() {
		var r AvailabilityRow
		if err := rows.Scan(&r.DeviceID, &r.Name, &r.Group, &r.Address, &r.Kind, &r.CreatedAt, &r.Watched, &r.Problems, &r.PingRTT); err != nil {
			return nil, err
		}
		r.Down, r.Planned = downtime(down[r.DeviceID])
		out = append(out, r)
	}
	return out, rows.Err()
}

// outage is the time of one "device down" problem within a period.
type outage struct {
	from, to time.Time
	planned  bool // in maintenance
}

// outages reads the "device down" problems of a period per device, cut into
// their parts in and out of maintenance, by their start.
func (s *Store) outages(ctx context.Context, from, to time.Time, groupID int64) (map[int64][]outage, error) {
	rows, err := s.db.Query(ctx, `SELECT p.device_id, GREATEST(p.started_at,$1), LEAST(COALESCE(p.resolved_at,$2),$2),
		COALESCE((SELECT array_agg(m.from_at ORDER BY m.from_at) FROM problem_planned m WHERE m.problem_id=p.id), '{}'),
		COALESCE((SELECT array_agg(COALESCE(m.to_at,p.resolved_at,$2) ORDER BY m.from_at) FROM problem_planned m WHERE m.problem_id=p.id), '{}')
		FROM problems p JOIN devices d ON d.id=p.device_id
		WHERE p.check_id IS NULL AND p.key NOT LIKE '%:ha%' AND p.key NOT LIKE '%:log' AND p.started_at < $2 AND COALESCE(p.resolved_at,$2) > $1
		AND ($3::bigint = 0 OR d.group_id = $3) ORDER BY p.started_at`, from, to, groupID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64][]outage{}
	for rows.Next() {
		var id int64
		var o outage
		var since, until []time.Time
		if err := rows.Scan(&id, &o.from, &o.to, &since, &until); err != nil {
			return nil, err
		}
		out[id] = append(out[id], splitOutage(o, since, until)...)
	}
	for _, os := range out {
		slices.SortStableFunc(os, func(a, b outage) int { return a.from.Compare(b.from) })
	}
	return out, rows.Err()
}

// splitOutage cuts an outage at its times in maintenance (from since[i]
// until until[i], by their start).
func splitOutage(o outage, since, until []time.Time) []outage {
	var out []outage
	at := o.from
	add := func(to time.Time, planned bool) {
		if to.After(o.to) {
			to = o.to
		}
		if to.After(at) {
			out = append(out, outage{at, to, planned})
			at = to
		}
	}
	for i := range since {
		add(since[i], false)
		add(until[i], true)
	}
	add(o.to, false)
	return out
}

// downtime is how long a device was down outside and inside maintenance,
// from its outages by their start. Time in more than one of them counts
// once, as unplanned when one of them was.
func downtime(os []outage) (down, planned time.Duration) {
	var end, downEnd time.Time // up to where the time is counted: all of it, the unplanned
	var all time.Duration
	add := func(sum *time.Duration, end *time.Time, o outage) {
		if o.from.After(*end) {
			*end = o.from
		}
		if o.to.After(*end) {
			*sum += o.to.Sub(*end)
			*end = o.to
		}
	}
	for _, o := range os {
		add(&all, &end, o)
		if !o.planned {
			add(&down, &downEnd, o)
		}
	}
	return down, all - down
}
