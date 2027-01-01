package store

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/max-zit/watchzit/internal/textcut"
)

// ---- syslog messages and SNMP traps

// Log kinds.
const (
	LogSyslog = "syslog"
	LogTrap   = "trap"
	LogAgent  = "agent" // an agent: Windows event logs, the systemd journal
)

// TriggerLog opens problems from syslog messages and traps.
const TriggerLog = "log"

// LogMessage is one received syslog message or trap.
type LogMessage struct {
	ID       int64
	At       time.Time
	DeviceID int64 // 0: from an address no device has
	Device   string
	Source   netip.Addr
	Kind     string
	Facility int // syslog facility (-1 for traps)
	Severity int // syslog level 0 (emergency) … 7 (debug); traps 4 (warning)
	Host     string
	Tag      string
	Message  string
}

// Trim cuts the texts to what is stored. They are copies then: a short piece
// of a datagram does not keep all of it in memory.
func (m *LogMessage) Trim() {
	m.Host = strings.Clone(cutText(m.Host, 200))
	m.Tag = strings.Clone(cutText(m.Tag, 100))
	m.Message = strings.Clone(cutText(m.Message, 4000))
}

// AddLogs stores received messages.
func (s *Store) AddLogs(ctx context.Context, ms []LogMessage) error {
	if len(ms) == 0 {
		return nil
	}
	at, dev, src, kind, fac, sev, host, tag, msg := []time.Time{}, []*int64{}, []string{}, []string{}, []int16{}, []int16{}, []string{}, []string{}, []string{}
	for _, m := range ms {
		m.Trim()
		at = append(at, m.At)
		if m.DeviceID != 0 {
			id := m.DeviceID
			dev = append(dev, &id)
		} else {
			dev = append(dev, nil)
		}
		src = append(src, m.Source.String())
		kind = append(kind, m.Kind)
		fac = append(fac, int16(m.Facility)) // #nosec G115 -- 0–23 or -1
		sev = append(sev, int16(m.Severity)) // #nosec G115 -- 0–7
		host = append(host, m.Host)
		tag = append(tag, m.Tag)
		msg = append(msg, m.Message)
	}
	// a device removed since the receiver read the addresses: its messages
	// stay, without a device
	add := func() error {
		_, err := s.db.Exec(ctx, `INSERT INTO log_messages(at, device_id, source, kind, facility, severity, host, tag, message)
			SELECT t.at, (SELECT d.id FROM devices d WHERE d.id=t.dev), t.src, t.kind, t.fac, t.sev, t.host, t.tag, t.msg
			FROM unnest($1::timestamptz[], $2::bigint[], $3::inet[], $4::text[], $5::smallint[], $6::smallint[], $7::text[], $8::text[], $9::text[])
				WITH ORDINALITY AS t(at, dev, src, kind, fac, sev, host, tag, msg, n) ORDER BY t.n`,
			at, dev, src, kind, fac, sev, host, tag, msg)
		return err
	}
	err := add()
	if isFK(err) { // removed at this very moment
		err = add()
	}
	return err
}

func cutText(s string, n int) string { return textcut.Cut(s, n) }

// LogFilter selects messages.
type LogFilter struct {
	DeviceID int64
	Kind     string
	MaxLevel int    // only levels up to this (0–7; 7 = all, 0 = emergencies only)
	Text     string // contains, case-insensitive
	Before   int64  // older than this ID (paging)
	Since    time.Time
	Limit    int
}

// Logs lists messages, newest first.
func (s *Store) Logs(ctx context.Context, f LogFilter) ([]*LogMessage, error) {
	if f.Limit <= 0 || f.Limit > 5000 {
		f.Limit = 200
	}
	if f.MaxLevel < 0 || f.MaxLevel > 7 {
		f.MaxLevel = 7
	}
	rows, err := s.db.Query(ctx, `SELECT l.id, l.at, COALESCE(l.device_id,0), COALESCE(d.name,''), host(l.source), l.kind, l.facility, l.severity, l.host, l.tag, l.message
		FROM log_messages l LEFT JOIN devices d ON d.id=l.device_id
		WHERE ($1::bigint = 0 OR l.device_id=$1) AND ($2 = '' OR l.kind=$2) AND l.severity <= $3
		AND ($4 = '' OR l.message ILIKE '%' || $4 || '%' OR l.tag ILIKE '%' || $4 || '%' OR l.host ILIKE '%' || $4 || '%')
		AND ($5::bigint = 0 OR l.id < $5) AND l.at >= $6
		ORDER BY l.id DESC LIMIT $7`,
		f.DeviceID, f.Kind, f.MaxLevel, likeEscape(f.Text), f.Before, f.Since, f.Limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*LogMessage
	for rows.Next() {
		m := &LogMessage{}
		var src string
		if err := rows.Scan(&m.ID, &m.At, &m.DeviceID, &m.Device, &src, &m.Kind, &m.Facility, &m.Severity, &m.Host, &m.Tag, &m.Message); err != nil {
			return nil, err
		}
		m.Source, _ = netip.ParseAddr(src)
		out = append(out, m)
	}
	return out, rows.Err()
}

// RecentLogs reads, for each of the given devices on its own, its newest
// messages since a time (at most perDevice of them, newest first) up to a
// syslog level and of the given kinds (none: all). A log trigger reads its
// devices this way, so a busy device cannot push another device's
// messages out of the window. Each device is one walk down the
// (device_id, at) index.
func (s *Store) RecentLogs(ctx context.Context, devices []int64, since time.Time, maxLevel int, kinds []string, perDevice int) (map[int64][]*LogMessage, error) {
	return s.RecentLogsMatching(ctx, devices, since, maxLevel, kinds, perDevice, LogMatch{})
}

// LogMatch narrows RecentLogsMatching down to the messages whose text (the
// tag, a space and the message) contains Text (case ignored) and matches
// the PostgreSQL regular expression Regex (case ignored); empty: no such
// condition. It runs before the per-device limit, so a busy device's other
// messages cannot push a matching one out.
type LogMatch struct {
	Text  string
	Regex string
}

// RecentLogsMatching is RecentLogs with a text or pattern condition.
func (s *Store) RecentLogsMatching(ctx context.Context, devices []int64, since time.Time, maxLevel int, kinds []string, perDevice int, match LogMatch) (map[int64][]*LogMessage, error) {
	out := map[int64][]*LogMessage{}
	if len(devices) == 0 || perDevice <= 0 {
		return out, nil
	}
	if kinds == nil {
		kinds = []string{}
	}
	rows, err := s.db.Query(ctx, `SELECT l.id, l.at, l.device_id, l.kind, l.facility, l.severity, l.host, l.tag, l.message
		FROM unnest($1::bigint[]) AS d(id) CROSS JOIN LATERAL (
			SELECT m.id, m.at, m.device_id, m.kind, m.facility, m.severity, m.host, m.tag, m.message FROM log_messages m
			WHERE m.device_id = d.id AND m.at >= $2 AND m.severity <= $3 AND (cardinality($4::text[]) = 0 OR m.kind = ANY($4::text[]))
			AND ($6 = '' OR (m.tag || ' ' || m.message) ILIKE '%' || $6 || '%')
			AND ($7 = '' OR (m.tag || ' ' || m.message) ~* $7)
			ORDER BY m.at DESC LIMIT $5) l
		ORDER BY l.device_id, l.at DESC, l.id DESC`,
		devices, since, maxLevel, kinds, perDevice, likeEscape(match.Text), match.Regex)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		m := &LogMessage{}
		if err := rows.Scan(&m.ID, &m.At, &m.DeviceID, &m.Kind, &m.Facility, &m.Severity, &m.Host, &m.Tag, &m.Message); err != nil {
			return nil, err
		}
		out[m.DeviceID] = append(out[m.DeviceID], m)
	}
	return out, rows.Err()
}

// IsLogRegexError reports PostgreSQL refusing LogMatch.Regex as a regular
// expression (an error of RecentLogsMatching).
func IsLogRegexError(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "2201B" // invalid_regular_expression
}

// likeEscape makes s a literal for LIKE (its escape character is \).
func likeEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(strings.TrimSpace(s))
}

// PruneLogs deletes messages older than the given time.
func (s *Store) PruneLogs(ctx context.Context, before time.Time) (int64, error) {
	tag, err := s.db.Exec(ctx, `DELETE FROM log_messages WHERE at < $1`, before)
	return tag.RowsAffected(), err
}

// DeviceAddresses maps the addresses of devices to their IDs (to know who
// sent a message). Of several devices with an address (networks of two
// sites can overlap) it is the one the console monitors itself, then the
// oldest.
func (s *Store) DeviceAddresses(ctx context.Context) (map[netip.Addr]int64, error) {
	rows, err := s.db.Query(ctx, `SELECT id, address FROM devices ORDER BY collector_id IS NOT NULL, agent_key IS NOT NULL, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[netip.Addr]int64{}
	for rows.Next() {
		var id int64
		var a string
		if err := rows.Scan(&id, &a); err != nil {
			return nil, err
		}
		if ip, err := netip.ParseAddr(strings.TrimSpace(a)); err == nil {
			ip = ip.Unmap()
			if _, dup := out[ip]; !dup {
				out[ip] = id
			}
		}
	}
	return out, rows.Err()
}
