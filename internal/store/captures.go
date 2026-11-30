package store

import (
	"context"
	"encoding/json"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/max-zit/watchzit/internal/capture"
)

// Findings of network captures (the capture files are not kept). Several
// captures add up: hosts are merged by MAC address.

// Captured is everything the captures showed so far.
type Captured struct {
	Hosts      []capture.Host
	Neighbours []capture.Neighbour
	Roots      []capture.STPRoot
	Gateway    string
	Last       time.Time
}

// AddCapture merges what a capture showed into the findings.
func (s *Store) AddCapture(ctx context.Context, f *capture.Finding) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	now := s.now()
	put := func(kind, key string, v any) error {
		raw, _ := json.Marshal(v)
		_, err := tx.Exec(ctx, `INSERT INTO capture_findings(kind, key, data, first_seen, last_seen) VALUES($1,$2,$3,$4,$4)
			ON CONFLICT (kind, key) DO UPDATE SET data=EXCLUDED.data, last_seen=EXCLUDED.last_seen`, kind, key, raw, now)
		return err
	}
	var hosts int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM capture_findings WHERE kind='host'`).Scan(&hosts); err != nil {
		return err
	}
	for _, h := range f.Hosts {
		var raw []byte
		err := tx.QueryRow(ctx, `SELECT data FROM capture_findings WHERE kind='host' AND key=$1`, h.MAC).Scan(&raw)
		switch {
		case err == pgx.ErrNoRows:
			if hosts >= capture.MaxHosts {
				continue
			}
			hosts++
		case err != nil:
			return err
		default:
			var old capture.Host
			if json.Unmarshal(raw, &old) == nil {
				h = mergeHost(old, h)
			}
		}
		if err := put("host", h.MAC, h); err != nil {
			return err
		}
	}
	for _, n := range f.Neighbours {
		if err := put("neighbour", truncate(n.Via+"|"+n.Name+"|"+n.Port+"|"+n.MAC, 300), n); err != nil {
			return err
		}
	}
	for _, r := range f.Roots {
		if err := put("root", strconv.Itoa(r.VLAN), r); err != nil {
			return err
		}
	}
	if f.Gateway != "" {
		if err := put("gateway", "gateway", f.Gateway); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// mergeHost adds what a newer capture says about a host to what was known.
func mergeHost(old, h capture.Host) capture.Host {
	for _, ip := range old.IPs {
		found := false
		for _, x := range h.IPs {
			found = found || x == ip
		}
		if !found && len(h.IPs) < 8 {
			h.IPs = append(h.IPs, ip)
		}
	}
	for _, src := range old.Sources {
		found := false
		for _, x := range h.Sources {
			found = found || x == src
		}
		if !found && len(h.Sources) < 8 {
			h.Sources = append(h.Sources, src)
		}
	}
	if h.Name == "" {
		h.Name = old.Name
	}
	if h.Vendor == "" {
		h.Vendor = old.Vendor
	}
	if h.VLAN == 0 {
		h.VLAN = old.VLAN
	}
	return h
}

// CaptureFindings returns what the captures showed.
func (s *Store) CaptureFindings(ctx context.Context) (*Captured, error) {
	rows, err := s.db.Query(ctx, `SELECT kind, data, last_seen FROM capture_findings ORDER BY kind, key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	c := &Captured{}
	for rows.Next() {
		var kind string
		var raw []byte
		var at time.Time
		if err := rows.Scan(&kind, &raw, &at); err != nil {
			return nil, err
		}
		if at.After(c.Last) {
			c.Last = at
		}
		switch kind {
		case "host":
			var h capture.Host
			if json.Unmarshal(raw, &h) == nil {
				c.Hosts = append(c.Hosts, h)
			}
		case "neighbour":
			var n capture.Neighbour
			if json.Unmarshal(raw, &n) == nil {
				c.Neighbours = append(c.Neighbours, n)
			}
		case "root":
			var r capture.STPRoot
			if json.Unmarshal(raw, &r) == nil {
				c.Roots = append(c.Roots, r)
			}
		case "gateway":
			_ = json.Unmarshal(raw, &c.Gateway)
		}
	}
	return c, rows.Err()
}

// ClearCaptures forgets what the captures showed.
func (s *Store) ClearCaptures(ctx context.Context) error {
	_, err := s.db.Exec(ctx, `DELETE FROM capture_findings`)
	return err
}
