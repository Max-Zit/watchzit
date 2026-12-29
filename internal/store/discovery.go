package store

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

// ---- network discovery

// DiscoveryRange is an address range to scan.
type DiscoveryRange struct {
	ID          int64
	CIDR        string
	Every       string // "", day, week
	LastRun     *time.Time
	LastFound   int
	CollectorID int64  // scanned by this remote collector (0: the console)
	Collector   string // its name
	SNMP        bool   // the scan tries the SNMP profiles (added by an administrator)
	// Profiles are the SNMP profiles it tries, chosen by an administrator
	// (nil: see RangeProfiles)
	Profiles []int64
}

// Due reports whether a scheduled range should run at now.
func (r *DiscoveryRange) Due(now time.Time) bool {
	var gap time.Duration
	switch r.Every {
	case "day":
		gap = 24 * time.Hour
	case "week":
		gap = 7 * 24 * time.Hour
	default:
		return false
	}
	return r.LastRun == nil || now.Sub(*r.LastRun) >= gap-time.Minute
}

// DiscoveredHost is a host a scan found that is not a device yet.
type DiscoveredHost struct {
	Address   netip.Addr
	RangeID   int64
	Name      string
	DNSName   string
	SysName   string
	SysDescr  string
	Vendor    string
	Kind      string
	Ports     []int32
	Ping      bool
	SNMP      int64
	Collector int64  // the remote collector that found it (its devices run there)
	Site      string // the name of that collector
	FirstSeen time.Time
	LastSeen  time.Time
}

// DiscoveryRanges lists the ranges.
func (s *Store) DiscoveryRanges(ctx context.Context) ([]*DiscoveryRange, error) {
	rows, err := s.db.Query(ctx, `SELECT r.id, r.cidr, r.every, r.last_run, r.last_found, COALESCE(r.collector_id,0), COALESCE(d.name,''), r.snmp, r.snmp_profiles
		FROM discovery_ranges r LEFT JOIN devices d ON d.id=r.collector_id ORDER BY r.cidr`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*DiscoveryRange
	for rows.Next() {
		r := &DiscoveryRange{}
		if err := rows.Scan(&r.ID, &r.CIDR, &r.Every, &r.LastRun, &r.LastFound, &r.CollectorID, &r.Collector, &r.SNMP, &r.Profiles); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// CreateDiscoveryRange adds a range (already checked by the caller).
// With snmp the scans try the SNMP profiles' passwords on its addresses.
func (s *Store) CreateDiscoveryRange(ctx context.Context, cidr, every string, collectorID int64, snmp bool) (int64, error) {
	if every != "" && every != "day" && every != "week" {
		return 0, errors.New("unknown schedule")
	}
	var id int64
	err := s.db.QueryRow(ctx, `INSERT INTO discovery_ranges(cidr, every, collector_id, snmp) VALUES($1,$2,$3,$4) RETURNING id`, cidr, every, nullID(collectorID), snmp).Scan(&id)
	if isUnique(err) {
		return 0, ErrConflict
	}
	return id, err
}

// SetRangeProfiles sets the SNMP profiles the scans of a range try (none:
// the default).
func (s *Store) SetRangeProfiles(ctx context.Context, id int64, profiles []int64) error {
	if len(profiles) == 0 {
		profiles = nil
	}
	_, err := s.db.Exec(ctx, `UPDATE discovery_ranges SET snmp_profiles=$2 WHERE id=$1`, id, profiles)
	return err
}

// RangeProfiles are the SNMP profiles the scans of a range try: those an
// administrator chose, else all of them from the console, and from a remote
// collector only those of the devices it runs. A collector gets the
// passwords, and its site has no business with the ones of other sites.
func (s *Store) RangeProfiles(ctx context.Context, r *DiscoveryRange) ([]*SNMPProfile, error) {
	if !r.SNMP {
		return nil, nil
	}
	all, err := s.SNMPProfiles(ctx)
	if err != nil {
		return nil, err
	}
	chosen := r.Profiles
	if chosen == nil {
		if r.CollectorID == 0 {
			return all, nil
		}
		if err := s.db.QueryRow(ctx, `SELECT COALESCE(array_agg(DISTINCT snmp_profile_id), '{}') FROM devices WHERE collector_id=$1 AND snmp_profile_id IS NOT NULL`, r.CollectorID).Scan(&chosen); err != nil {
			return nil, err
		}
	}
	var out []*SNMPProfile
	for _, p := range all {
		if slices.Contains(chosen, p.ID) {
			out = append(out, p)
		}
	}
	return out, nil
}

// SetDiscoveryRange changes the schedule of a range.
func (s *Store) SetDiscoveryRange(ctx context.Context, id int64, every string) error {
	if every != "" && every != "day" && every != "week" {
		return errors.New("unknown schedule")
	}
	_, err := s.db.Exec(ctx, `UPDATE discovery_ranges SET every=$2 WHERE id=$1`, id, every)
	return err
}

// DeleteDiscoveryRange removes a range and the hosts only it found.
func (s *Store) DeleteDiscoveryRange(ctx context.Context, id int64) error {
	_, err := s.db.Exec(ctx, `DELETE FROM discovery_ranges WHERE id=$1`, id)
	return err
}

// atSite is the SQL that a device (alias d) is in the network of a site,
// named by its collector: run by it, the collector itself, a computer whose
// agent comes from the same (public) address, or one the console sees under
// this very address, so that it is no other site's.
func atSite(d, collector string) string {
	return `(COALESCE(` + d + `.collector_id,0)=COALESCE(` + collector + `,0) OR ` + d + `.id=` + collector + ` OR
		` + d + `.agent_ip<>'' AND ` + d + `.agent_ip=(SELECT cd.agent_ip FROM devices cd WHERE cd.id=` + collector + `)
		OR ` + d + `.agent_ip<>'' AND ` + d + `.agent_ip=` + d + `.address)`
}

// SaveDiscovery records a scan of a range: hosts that are devices already
// are left out; new ones are added, known ones refreshed.
func (s *Store) SaveDiscovery(ctx context.Context, rangeID int64, hosts []DiscoveredHost, at time.Time) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// the devices of the same site: another one can use the same network
	rows, err := tx.Query(ctx, `SELECT d.address FROM devices d JOIN discovery_ranges r ON r.id=$1 WHERE `+atSite("d", "r.collector_id"), rangeID)
	if err != nil {
		return err
	}
	list, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	known := map[netip.Addr]bool{}
	for _, x := range list {
		if a, err := netip.ParseAddr(x); err == nil {
			known[a.Unmap()] = true
		}
	}
	n := 0
	for _, h := range hosts {
		if known[h.Address.Unmap()] {
			continue
		}
		n++
		if h.Ports == nil { // it answers only a ping
			h.Ports = []int32{}
		}
		var prof *int64
		if h.SNMP != 0 {
			prof = &h.SNMP
		}
		if _, err := tx.Exec(ctx, `INSERT INTO discovered_hosts(address, range_id, name, dns_name, sys_name, sys_descr, vendor, kind, ports, ping, snmp_profile, first_seen, last_seen, collector_id)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$12,(SELECT collector_id FROM discovery_ranges WHERE id=$2))
			ON CONFLICT (address, COALESCE(collector_id, 0)) DO UPDATE SET range_id=EXCLUDED.range_id, name=EXCLUDED.name, dns_name=EXCLUDED.dns_name, sys_name=EXCLUDED.sys_name,
			sys_descr=EXCLUDED.sys_descr, vendor=EXCLUDED.vendor, kind=EXCLUDED.kind, ports=EXCLUDED.ports, ping=EXCLUDED.ping, snmp_profile=EXCLUDED.snmp_profile, last_seen=EXCLUDED.last_seen, collector_id=EXCLUDED.collector_id`,
			h.Address.String(), rangeID, cutText(h.Name, 100), cutText(h.DNSName, 255), cutText(h.SysName, 255), cutText(h.SysDescr, 500), h.Vendor, h.Kind, h.Ports, h.Ping, prof, at); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE discovery_ranges SET last_run=$2, last_found=$3 WHERE id=$1`, rangeID, at, n); err != nil {
		return err
	}
	// hosts that became devices meanwhile
	if _, err := tx.Exec(ctx, `DELETE FROM discovered_hosts h USING devices d WHERE d.address = host(h.address) AND `+atSite("d", "h.collector_id")); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// DiscoveredHosts lists the hosts found that are not devices (dismissed
// ones only when asked).
func (s *Store) DiscoveredHosts(ctx context.Context, dismissed bool) ([]*DiscoveredHost, error) {
	rows, err := s.db.Query(ctx, `SELECT host(h.address), COALESCE(h.range_id,0), h.name, h.dns_name, h.sys_name, h.sys_descr, h.vendor, h.kind, h.ports, h.ping,
		COALESCE(h.snmp_profile,0), h.first_seen, h.last_seen, COALESCE(h.collector_id,0), COALESCE(c.name,'')
		FROM discovered_hosts h LEFT JOIN devices c ON c.id=h.collector_id
		WHERE h.dismissed = $1 AND NOT EXISTS (SELECT 1 FROM devices d WHERE d.address = host(h.address) AND `+atSite("d", "h.collector_id")+`)
		ORDER BY h.address, h.collector_id NULLS FIRST`, dismissed)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*DiscoveredHost
	for rows.Next() {
		h := &DiscoveredHost{}
		var a string
		if err := rows.Scan(&a, &h.RangeID, &h.Name, &h.DNSName, &h.SysName, &h.SysDescr, &h.Vendor, &h.Kind, &h.Ports, &h.Ping, &h.SNMP, &h.FirstSeen, &h.LastSeen, &h.Collector, &h.Site); err != nil {
			return nil, err
		}
		h.Address, _ = netip.ParseAddr(a)
		out = append(out, h)
	}
	return out, rows.Err()
}

// Key names a found host in forms: its address, after the collector of its
// site if it has one.
func (h *DiscoveredHost) Key() string {
	if h.Collector == 0 {
		return h.Address.String()
	}
	return strconv.FormatInt(h.Collector, 10) + "/" + h.Address.String()
}

// DismissHosts hides found hosts, named by their keys (or shows them
// again).
func (s *Store) DismissHosts(ctx context.Context, keys []string, dismiss bool) error {
	_, err := s.db.Exec(ctx, `UPDATE discovered_hosts SET dismissed=$2 WHERE COALESCE(collector_id || '/', '') || host(address) = ANY($1)`, keys, dismiss)
	return err
}
