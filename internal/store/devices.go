package store

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/max-zit/watchzit/internal/snmp"
	"github.com/max-zit/watchzit/internal/textcut"
)

// Device and check states, from best to worst (Worst picks the last).
const (
	StatusUp      = "up"
	StatusUnknown = "unknown"
	StatusWarning = "warning"
	StatusDown    = "down"
	StatusPaused  = "paused"
)

// Device kinds (icons and later templates).
var DeviceKinds = []string{"router", "switch", "firewall", "server", "pc", "printer", "ups", "accesspoint", "camera", "other"}

// ---- groups

// Group is a folder of devices.
type Group struct {
	ID      int64
	Name    string
	Notes   string
	Devices int
	SLA     float64 // availability target in percent (0 = none)
	// Triggers are the names of the triggers of this group only: they are
	// deleted with it.
	Triggers []string
}

// Groups lists the groups with their device counts.
func (s *Store) Groups(ctx context.Context) ([]Group, error) {
	rows, err := s.db.Query(ctx, `SELECT g.id, g.name, g.notes, (SELECT count(*) FROM devices d WHERE d.group_id=g.id), g.sla_target::float8,
		ARRAY(SELECT t.name FROM triggers t WHERE t.group_id=g.id ORDER BY lower(t.name)) FROM device_groups g ORDER BY lower(g.name)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Group
	for rows.Next() {
		var g Group
		if err := rows.Scan(&g.ID, &g.Name, &g.Notes, &g.Devices, &g.SLA, &g.Triggers); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func cleanName(n string) (string, error) {
	n = strings.TrimSpace(n)
	if n == "" || len(n) > 100 || strings.ContainsAny(n, "\x00\r\n\t") {
		return "", errors.New("the name must be 1–100 characters on one line")
	}
	return n, nil
}

// CreateGroup adds a group.
func (s *Store) CreateGroup(ctx context.Context, name, notes string) (int64, error) {
	name, err := cleanName(name)
	if err != nil {
		return 0, err
	}
	var id int64
	err = s.db.QueryRow(ctx, `INSERT INTO device_groups(name, notes) VALUES($1,$2) RETURNING id`, name, strings.TrimSpace(notes)).Scan(&id)
	if isUnique(err) {
		return 0, ErrConflict
	}
	return id, err
}

// UpdateGroup renames a group.
func (s *Store) UpdateGroup(ctx context.Context, id int64, name, notes string) error {
	name, err := cleanName(name)
	if err != nil {
		return err
	}
	tag, err := s.db.Exec(ctx, `UPDATE device_groups SET name=$2, notes=$3 WHERE id=$1`, id, name, strings.TrimSpace(notes))
	if isUnique(err) {
		return ErrConflict
	}
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// DeleteGroup removes a group and the triggers that watch only it; its
// devices stay, without a group. It returns what was deleted.
func (s *Store) DeleteGroup(ctx context.Context, id int64) (*Group, error) {
	g := &Group{ID: id}
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		// locked: no trigger can be added to it any more
		if err := tx.QueryRow(ctx, `SELECT name FROM device_groups WHERE id=$1 FOR UPDATE`, id).Scan(&g.Name); err != nil {
			return notFound(err)
		}
		if err := tx.QueryRow(ctx, `SELECT ARRAY(SELECT name FROM triggers WHERE group_id=$1 ORDER BY lower(name))`, id).Scan(&g.Triggers); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `DELETE FROM device_groups WHERE id=$1`, id)
		return err
	})
	if err != nil {
		return nil, err
	}
	return g, nil
}

// ---- devices

// Device is a monitored network device or computer.
type Device struct {
	ID          int64
	GroupID     *int64
	Group       string
	Name        string
	Address     string
	Kind        string
	WebURL      string
	WebName     string    // label of the web interface button ("" = the default)
	WebLinks    []WebLink // more links
	Notes       string
	Paused      bool
	SNMPProfile int64 // 0 = none
	Parent      int64 // device this one depends on (0 = none)
	ParentName  string
	Status      string
	StatusSince time.Time
	CreatedAt   time.Time
	Checks      int
	ChecksDown  int
	Collector   bool   // this agent runs the checks of other devices
	CollectorID int64  // the collector that runs this device's checks (0 = the console)
	CollectedBy string // its name
	BackupID    int64  // the collector that takes over while that one is offline
	BackupName  string
}

const deviceCols = `d.id, d.group_id, COALESCE(g.name,''), d.name, d.address, d.kind, d.web_url, d.web_name, d.web_links, d.notes, d.paused, COALESCE(d.snmp_profile_id,0), COALESCE(d.parent_id,0), COALESCE((SELECT p.name FROM devices p WHERE p.id=d.parent_id),''), d.status, d.status_since, d.created_at,
	(SELECT count(*) FROM checks c WHERE c.device_id=d.id), (SELECT count(*) FROM checks c WHERE c.device_id=d.id AND c.status='down' AND NOT c.paused),
	d.collector, COALESCE(d.collector_id,0), COALESCE((SELECT x.name FROM devices x WHERE x.id=d.collector_id),''),
	COALESCE(d.collector_backup_id,0), COALESCE((SELECT x.name FROM devices x WHERE x.id=d.collector_backup_id),'')`

func scanDevice(row interface{ Scan(...any) error }) (*Device, error) {
	d := &Device{}
	var links []byte
	err := row.Scan(&d.ID, &d.GroupID, &d.Group, &d.Name, &d.Address, &d.Kind, &d.WebURL, &d.WebName, &links, &d.Notes, &d.Paused, &d.SNMPProfile, &d.Parent, &d.ParentName, &d.Status, &d.StatusSince, &d.CreatedAt, &d.Checks, &d.ChecksDown, &d.Collector, &d.CollectorID, &d.CollectedBy, &d.BackupID, &d.BackupName)
	_ = json.Unmarshal(links, &d.WebLinks)
	return d, err
}

// DeviceFilter narrows the device list.
type DeviceFilter struct {
	Query    string
	GroupID  int64 // 0 = all, -1 = without a group
	Status   string
	SNMPOnly bool
}

// deviceFilterSQL applies a DeviceFilter: $1 likeText(Query), $2 GroupID,
// $3 Status, $4 SNMPOnly.
const deviceFilterSQL = `($1 = '%%' OR d.name ILIKE $1 OR d.address ILIKE $1 OR d.notes ILIKE $1 OR EXISTS (SELECT 1 FROM device_field_values v WHERE v.device_id=d.id AND v.value ILIKE $1))
		AND ($2::bigint = 0 OR ($2 = -1 AND d.group_id IS NULL) OR d.group_id = $2)
		AND ($3 = '' OR d.status = $3) AND (NOT $4 OR d.snmp_profile_id IS NOT NULL)`

// likeText is a pattern that finds q anywhere in a text.
func likeText(q string) string {
	return "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(strings.TrimSpace(q)) + "%"
}

// Devices lists devices, worst status first.
func (s *Store) Devices(ctx context.Context, f DeviceFilter) ([]*Device, error) {
	rows, err := s.db.Query(ctx, `SELECT `+deviceCols+` FROM devices d LEFT JOIN device_groups g ON g.id=d.group_id
		WHERE `+deviceFilterSQL+`
		ORDER BY array_position(ARRAY['down','warning','unknown','up','paused'], d.status), lower(d.name)`, likeText(f.Query), f.GroupID, f.Status, f.SNMPOnly)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Device
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// DeviceByID loads a device.
func (s *Store) DeviceByID(ctx context.Context, id int64) (*Device, error) {
	d, err := scanDevice(s.db.QueryRow(ctx, `SELECT `+deviceCols+` FROM devices d LEFT JOIN device_groups g ON g.id=d.group_id WHERE d.id=$1`, id))
	return d, notFound(err)
}

// StatusCounts counts devices per status.
func (s *Store) StatusCounts(ctx context.Context) (map[string]int, error) {
	rows, err := s.db.Query(ctx, `SELECT status, count(*) FROM devices GROUP BY status`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var st string
		var n int
		if err := rows.Scan(&st, &n); err != nil {
			return nil, err
		}
		out[st] = n
	}
	return out, rows.Err()
}

var hostRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}))*\.?$`)

// ValidAddress accepts an IP address or a DNS name (nothing that could be
// read as an option or a URL by a tool that gets it later).
func ValidAddress(a string) error {
	if _, err := netip.ParseAddr(a); err == nil {
		return nil
	}
	if len(a) <= 253 && hostRE.MatchString(a) && !strings.HasPrefix(a, "-") {
		return nil
	}
	return errors.New("the address must be an IP address or a host name")
}

// DeviceInput is what the device form sets.
type DeviceInput struct {
	GroupID  int64 // 0 = none
	Name     string
	Address  string
	Kind     string
	WebURL   string
	WebName  string
	WebLinks []WebLink
	Notes    string
	Paused   bool
	SNMP     int64 // profile, 0 = none
	Parent   int64 // device this one depends on, 0 = none
}

func (in *DeviceInput) clean() error {
	var err error
	if in.Name, err = cleanName(in.Name); err != nil {
		return err
	}
	in.Address = strings.TrimSpace(in.Address)
	if err := ValidAddress(in.Address); err != nil {
		return err
	}
	ok := false
	for _, k := range DeviceKinds {
		ok = ok || k == in.Kind
	}
	if !ok {
		in.Kind = "other"
	}
	in.WebURL = strings.TrimSpace(in.WebURL)
	if in.WebURL != "" {
		u, err := url.Parse(in.WebURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || len(in.WebURL) > 500 {
			return errors.New("the web address must start with http:// or https://")
		}
	}
	if in.WebName, err = cleanLabel(in.WebName, 60); err != nil {
		return errors.New("the name of a link can have at most 60 characters on one line")
	}
	if in.WebLinks, err = cleanWebLinks(in.WebLinks); err != nil {
		return err
	}
	in.Notes = strings.TrimSpace(in.Notes)
	if len(in.Notes) > 4000 {
		return errors.New("the notes are too long")
	}
	return nil
}

func nullID(id int64) *int64 {
	if id <= 0 {
		return nil
	}
	return &id
}

// CreateDevice adds a device.
func (s *Store) CreateDevice(ctx context.Context, in DeviceInput) (int64, error) {
	if err := in.clean(); err != nil {
		return 0, err
	}
	status := StatusUnknown
	if in.Paused {
		status = StatusPaused
	}
	var id int64
	err := s.db.QueryRow(ctx, `INSERT INTO devices(group_id, name, address, kind, web_url, notes, paused, status, status_since, snmp_profile_id, parent_id, created_at, web_name, web_links) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$9,$12,$13) RETURNING id`,
		nullID(in.GroupID), in.Name, in.Address, in.Kind, in.WebURL, in.Notes, in.Paused, status, s.now(), nullID(in.SNMP), nullID(in.Parent), in.WebName, webLinksJSON(in.WebLinks)).Scan(&id)
	if isUnique(err) {
		return 0, ErrConflict
	}
	if isFK(err) {
		return 0, errors.New("the group, SNMP profile or parent device does not exist")
	}
	return id, err
}

// UpdateDevice changes a device.
func (s *Store) UpdateDevice(ctx context.Context, id int64, in DeviceInput) error {
	if err := in.clean(); err != nil {
		return err
	}
	if err := s.checkParent(ctx, id, in.Parent); err != nil {
		return err
	}
	if err := again(func() error { return s.updateDevice(ctx, id, in) }); err != nil {
		return err
	}
	return s.RefreshDeviceStatus(ctx, id)
}

func (s *Store) updateDevice(ctx context.Context, id int64, in DeviceInput) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := s.pauseChecks(ctx, tx, []int64{id}, in.Paused); err != nil {
		return err
	}
	// another address is another machine: network actions must be allowed anew
	tag, err := tx.Exec(ctx, `WITH off AS (UPDATE device_ops_access SET allowed=false WHERE device_id=$1 AND (SELECT lower(address) FROM devices WHERE id=$1) <> lower($4))
		UPDATE devices SET group_id=$2, name=$3, address=$4, kind=$5, web_url=$6, notes=$7, paused=$8, snmp_profile_id=$9, parent_id=$10, web_name=$11, web_links=$12 WHERE id=$1`,
		id, nullID(in.GroupID), in.Name, in.Address, in.Kind, in.WebURL, in.Notes, in.Paused, nullID(in.SNMP), nullID(in.Parent), in.WebName, webLinksJSON(in.WebLinks))
	if isUnique(err) {
		return ErrConflict
	}
	if isFK(err) {
		return errors.New("the group, SNMP profile or parent device does not exist")
	}
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	if err == nil {
		err = tx.Commit(ctx)
	}
	return err
}

// pauseChecks clears the last results of the checks of devices that are
// about to be paused or unpaused (devices already in that state are left
// alone): what was true before the pause says nothing about now, and an old
// result would look like a loss of data. The caller changes the devices.
func (s *Store) pauseChecks(ctx context.Context, tx pgx.Tx, devices []int64, paused bool) error {
	if err := lockChecks(ctx, tx, `d.id = ANY($1) AND d.paused <> $2`, devices, paused); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE checks c SET status='unknown', status_since=$2, last_run=NULL, last_text='', last_values='{}'
		FROM devices d WHERE d.id=c.device_id AND d.id = ANY($1) AND d.paused <> $3`, devices, s.now(), paused)
	return err
}

// DeviceHoldsSecrets reports whether stored passwords go to the device's
// address: a check with a password or token, its SNMP profile, its
// configuration backup, the login of its network actions.
func (s *Store) DeviceHoldsSecrets(ctx context.Context, id int64) (bool, error) {
	var held bool
	err := s.db.QueryRow(ctx, `SELECT `+holdsSecretsSQL+` FROM devices WHERE id=$1`, id).Scan(&held)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return held, err
}

// holdsSecretsSQL is DeviceHoldsSecrets as an SQL condition on a row of
// devices (the table not aliased).
//
// #nosec G101 -- an SQL condition that only tests whether secrets exist
const holdsSecretsSQL = `(devices.snmp_profile_id IS NOT NULL
	OR EXISTS(SELECT 1 FROM checks hc WHERE hc.device_id=devices.id AND COALESCE(hc.params->>'secret','') <> '')
	OR EXISTS(SELECT 1 FROM device_backup hb WHERE hb.device_id=devices.id AND (hb.secret <> '' OR hb.key <> ''))
	OR EXISTS(SELECT 1 FROM device_ops_access ho WHERE ho.device_id=devices.id AND ho.secret <> ''))`

// DeleteDevice removes a device and its checks; it returns the series
// whose samples must be deleted too.
func (s *Store) DeleteDevice(ctx context.Context, id int64) ([]int32, error) {
	ids, err := s.seriesOf(ctx, `SELECT s.id FROM series s JOIN checks c ON c.id=s.check_id WHERE c.device_id=$1`, id)
	if err != nil {
		return nil, err
	}
	return ids, again(func() error { return s.deleteDevice(ctx, id) })
}

func (s *Store) deleteDevice(ctx context.Context, id int64) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// its checks go with it: locked first, before the device, as elsewhere
	if err := lockChecks(ctx, tx, `d.id = $1`, id); err != nil {
		return err
	}
	// what it ran as a remote collector goes back to the console, without a
	// backup collector (the collector is locked first, as in SetCollector)
	if _, err := tx.Exec(ctx, `SELECT 1 FROM devices WHERE id=$1 FOR UPDATE`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE devices SET collector_id=NULL, collector_backup_id=NULL WHERE collector_id=$1`, id); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `DELETE FROM devices WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return tx.Commit(ctx)
}

func (s *Store) seriesOf(ctx context.Context, q string, id int64) ([]int32, error) {
	rows, err := s.db.Query(ctx, q, id)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[int32])
}

// RefreshDeviceStatus derives the device status from its checks: down when
// every check is down, warning when some are, unknown before the first
// result, paused when the device is paused. A device that was down stays
// down until a check says up: checks without a result (their collector went
// offline, one was added or unpaused) do not say that it is back.
func (s *Store) RefreshDeviceStatus(ctx context.Context, id int64) error {
	return s.refreshStatus(ctx, id, false)
}

// refreshStatus is RefreshDeviceStatus; downGone: a check that was down was
// just deleted or paused. Then only another check that is down keeps the
// device down, so it does not stay down for a check that is gone.
func (s *Store) refreshStatus(ctx context.Context, id int64, downGone bool) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// the device first, its checks read after that: of two at once the one
	// that waited would else write what it read before the other. Only this
	// one row is locked, the checks are not.
	if _, err := tx.Exec(ctx, `SELECT 1 FROM devices WHERE id=$1 FOR NO KEY UPDATE`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE devices d SET status=x.st, status_since=CASE WHEN d.status=x.st THEN d.status_since ELSE $2 END
		FROM (SELECT CASE
			WHEN dd.paused THEN 'paused'
			WHEN count(c.id) FILTER (WHERE NOT c.paused) = 0 THEN 'unknown'
			WHEN count(c.id) FILTER (WHERE NOT c.paused AND c.status='down') = count(c.id) FILTER (WHERE NOT c.paused) THEN 'down'
			WHEN dd.status='down' AND count(c.id) FILTER (WHERE NOT c.paused AND c.status='up') = 0
				AND ($3 OR count(c.id) FILTER (WHERE NOT c.paused AND c.status='down') > 0) THEN 'down'
			WHEN count(c.id) FILTER (WHERE NOT c.paused AND c.status='down') > 0 THEN 'warning'
			WHEN count(c.id) FILTER (WHERE NOT c.paused AND c.status='unknown') > 0 THEN 'unknown'
			ELSE 'up' END AS st
			FROM devices dd LEFT JOIN checks c ON c.device_id=dd.id WHERE dd.id=$1 GROUP BY dd.id, dd.paused) x
		WHERE d.id=$1`, id, s.now(), !downGone); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ---- checks

// Check types.
const (
	CheckICMP         = "icmp"
	CheckTCP          = "tcp"
	CheckSNMP         = "snmp"          // the agent answers; uptime
	CheckSNMPIf       = "snmp_if"       // one interface: traffic, errors, link state
	CheckSNMPCPU      = "snmp_cpu"      // processor load (HOST-RESOURCES)
	CheckSNMPStor     = "snmp_storage"  // memory or a disk (HOST-RESOURCES)
	CheckSNMPOID      = "snmp_oid"      // any numeric OID
	CheckSNMPSupply   = "snmp_supply"   // a printer supply (Printer-MIB): toner, ink, drum …
	CheckSNMPUPS      = "snmp_ups"      // a UPS (UPS-MIB or APC): battery, runtime, on battery
	CheckAgent        = "agent"         // the agent is connected; uptime
	CheckAgentCPU     = "agent_cpu"     // processor load (and load average)
	CheckAgentMem     = "agent_mem"     // memory and swap
	CheckAgentDisk    = "agent_disk"    // one file system / drive
	CheckAgentNet     = "agent_net"     // one network interface
	CheckAgentService = "agent_service" // one watched service
	CheckAgentProcess = "agent_process" // one watched process name: count, CPU, memory
	CheckHTTP         = "http"          // a web page: status, time, text, certificate
	CheckTLS          = "tls"           // a TLS certificate: days until it expires
	CheckDNS          = "dns"           // a DNS server answers a name
	CheckPostgres     = "pgsql"         // PostgreSQL: sign-in, response, connections
	CheckMySQL        = "mysql"         // MySQL or MariaDB
	CheckRouterOS     = "routeros"      // MikroTik RouterOS REST API: CPU, memory, uptime
	CheckJSON         = "jsonapi"       // a number from any JSON API
	CheckScenario     = "web_scenario"  // steps through a web application: sign in, open pages
	CheckHypervisor   = "hypervisor"    // VMware vSphere or Proxmox VE: hosts, machines, datastores
	CheckSSH          = "ssh_host"      // Linux over SSH, no agent: CPU, memory, swap, load, disk, uptime
	CheckWinRM        = "winrm"         // Windows over WinRM (WMI), no agent: CPU, memory, page file, disk, uptime
	CheckTrace        = "trace"         // the network path (traceroute, MTR-like): every hop with loss and latency
	CheckNTP          = "ntp"           // the device's NTP server: clock offset against the console, stratum
	CheckPortSec      = "port_security" // port security over an API: Aruba AOS-CX, FortiGate (FortiSwitch), MikroTik
	CheckWireless     = "wireless"      // access points of a controller over an API: MikroTik CAPsMAN, UniFi
	CheckSNMPClock    = "snmp_clock"    // the device clock (HOST-RESOURCES, CISCO-NTP-MIB): offset, stratum
	CheckSNMPSTP      = "snmp_stp"      // spanning tree (BRIDGE-MIB, Cisco PVST): root bridge, topology changes, port roles
	CheckSNMPPortSec  = "snmp_portsec"  // port security (Cisco, ArubaOS-Switch): violations, ports shut down
	CheckSNMPWLC      = "snmp_wlc"      // #nosec G101 -- a check type: a wireless controller (Cisco AireOS, Catalyst 9800): access points
)

// CheckTypes are the types a user can add by hand.
var CheckTypes = []string{CheckICMP, CheckTCP, CheckTrace, CheckHTTP, CheckScenario, CheckTLS, CheckDNS, CheckPostgres, CheckMySQL, CheckRouterOS, CheckJSON, CheckHypervisor, CheckSSH, CheckWinRM, CheckNTP, CheckPortSec, CheckWireless,
	CheckSNMP, CheckSNMPOID, CheckSNMPClock, CheckSNMPSTP, CheckSNMPPortSec, CheckSNMPWLC}

// IsSNMP tells whether a check type polls SNMP.
func IsSNMP(typ string) bool { return strings.HasPrefix(typ, "snmp") }

// IsAgent tells whether the agent reports a check (the poller skips it).
func IsAgent(typ string) bool { return strings.HasPrefix(typ, "agent") }

// CheckParams are the settings of a check (by type).
type CheckParams struct {
	// ICMP
	Count     int `json:"count,omitempty"`      // echo requests per run
	TimeoutMS int `json:"timeout_ms,omitempty"` // per request / connection
	// TCP
	Port int `json:"port,omitempty"`
	// SNMP
	IfIndex int     `json:"if_index,omitempty"` // interface
	IfName  string  `json:"if_name,omitempty"`
	IfGone  bool    `json:"if_gone,omitempty"` // the interface is gone, another one has its index (see InterfaceTaken)
	Index   int     `json:"index,omitempty"`   // hrStorage row
	Descr   string  `json:"descr,omitempty"`   // its description (rows move after reboots)
	OID     string  `json:"oid,omitempty"`
	Rate    bool    `json:"rate,omitempty"` // the OID is a counter: store the change per second
	Unit    string  `json:"unit,omitempty"`
	Scale   float64 `json:"scale,omitempty"` // value × scale (0 = 1)
	// HTTP, TLS, DNS, databases, APIs
	// web scenario: the steps (URL above is the base for steps that start with /)
	Steps    []WebStep `json:"steps,omitempty"`
	URL      string    `json:"url,omitempty"`      // HTTP, JSON API (empty: https://<address>/)
	Expect   int       `json:"expect,omitempty"`   // HTTP status code (0: any below 400)
	Contains string    `json:"contains,omitempty"` // HTTP body / DNS answer must contain it
	Insecure bool      `json:"insecure,omitempty"` // accept certificates that are not trusted
	Query    string    `json:"query,omitempty"`    // DNS name; TLS server name (SNI)
	RType    string    `json:"rtype,omitempty"`    // DNS record type
	User     string    `json:"user,omitempty"`     // databases, RouterOS, JSON API (basic)
	Secret   string    `json:"secret,omitempty"`   // password or token, sealed (never shown)
	Database string    `json:"database,omitempty"`
	Path     string    `json:"path,omitempty"`     // JSON API: where the number is (a.b.0.c)
	Auth     string    `json:"auth,omitempty"`     // JSON API: "", "basic" or "bearer"
	TLS      bool      `json:"tls,omitempty"`      // RouterOS: HTTPS (else HTTP); databases: only with a trusted certificate
	HV       string    `json:"hv,omitempty"`       // hypervisor platform: vsphere or proxmox
	HostKey  string    `json:"host_key,omitempty"` // SSH: SHA256 fingerprint of the host key
	MaxHops  int       `json:"max_hops,omitempty"` // traceroute: the TTL limit
	Vendor   string    `json:"vendor,omitempty"`   // port security / wireless over an API: which interface
	Site     string    `json:"site,omitempty"`     // UniFi: the sites, comma-separated ("" = default)
	Root     string    `json:"root,omitempty"`     // spanning tree: the root bridge last seen
}

// Check is one thing polled on a device.
type Check struct {
	ID          int64
	DeviceID    int64
	Device      string // name
	Address     string // of the device
	Type        string
	Name        string
	Params      CheckParams
	IntervalS   int
	Paused      bool
	DevPaused   bool
	Status      string
	StatusSince time.Time
	LastRun     *time.Time
	LastText    string
	CreatedAt   time.Time
	SNMPProfile int64 // of the device
	Series      []Series
	Collector   int64 // the remote collector that runs it (0 = the console)
	Backup      int64 // the one that takes over while it is offline
}

// Series is a metric of a check.
type Series struct {
	ID     int32
	Metric string
	Unit   string
}

const checkCols = `c.id, c.device_id, d.name, d.address, c.type, c.name, c.params, c.interval_s, c.paused, d.paused, c.status, c.status_since, c.last_run, c.last_text, c.created_at, COALESCE(d.snmp_profile_id,0), COALESCE(d.collector_id,0), COALESCE(d.collector_backup_id,0)`

func scanCheck(row interface{ Scan(...any) error }) (*Check, error) {
	c := &Check{}
	var raw []byte
	err := row.Scan(&c.ID, &c.DeviceID, &c.Device, &c.Address, &c.Type, &c.Name, &raw, &c.IntervalS, &c.Paused, &c.DevPaused, &c.Status, &c.StatusSince, &c.LastRun, &c.LastText, &c.CreatedAt, &c.SNMPProfile, &c.Collector, &c.Backup)
	if err == nil {
		err = json.Unmarshal(raw, &c.Params)
	}
	return c, err
}

func (s *Store) checks(ctx context.Context, where string, args ...any) ([]*Check, error) {
	rows, err := s.db.Query(ctx, `SELECT `+checkCols+` FROM checks c JOIN devices d ON d.id=c.device_id `+where+` ORDER BY c.device_id, c.type, c.name`, args...)
	if err != nil {
		return nil, err
	}
	var out []*Check
	byID := map[int64]*Check{}
	for rows.Next() {
		c, err := scanCheck(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, c)
		byID[c.ID] = c
	}
	rows.Close()
	if err := rows.Err(); err != nil || len(out) == 0 {
		return out, err
	}
	ids := make([]int64, 0, len(out))
	for _, c := range out {
		ids = append(ids, c.ID)
	}
	srows, err := s.db.Query(ctx, `SELECT check_id, id, metric, unit FROM series WHERE check_id = ANY($1) ORDER BY id`, ids)
	if err != nil {
		return nil, err
	}
	defer srows.Close()
	for srows.Next() {
		var cid int64
		var x Series
		if err := srows.Scan(&cid, &x.ID, &x.Metric, &x.Unit); err != nil {
			return nil, err
		}
		byID[cid].Series = append(byID[cid].Series, x)
	}
	return out, srows.Err()
}

// DeviceChecks lists the checks of a device.
func (s *Store) DeviceChecks(ctx context.Context, deviceID int64) ([]*Check, error) {
	return s.checks(ctx, `WHERE c.device_id=$1`, deviceID)
}

// AllChecks lists every check (the poller).
func (s *Store) AllChecks(ctx context.Context) ([]*Check, error) { return s.checks(ctx, ``) }

// CheckByID loads a check.
func (s *Store) CheckByID(ctx context.Context, id int64) (*Check, error) {
	cs, err := s.checks(ctx, `WHERE c.id=$1`, id)
	if err != nil {
		return nil, err
	}
	if len(cs) == 0 {
		return nil, ErrNotFound
	}
	return cs[0], nil
}

// CheckInput is what the check form sets.
type CheckInput struct {
	Type      string
	Name      string
	Params    CheckParams
	IntervalS int
	Paused    bool
	FormErr   error // the form could not be read (shown instead of a later, vaguer error)
	NewKey    bool  // SSH: forget the saved host key and accept the next one
}

// metricsOf are the series a check type writes.
func metricsOf(typ string, p CheckParams) []Series {
	switch typ {
	case CheckICMP:
		return []Series{{Metric: "rtt_ms", Unit: "ms"}, {Metric: "loss_pct", Unit: "%"}}
	case CheckTCP:
		return []Series{{Metric: "connect_ms", Unit: "ms"}}
	case CheckTrace:
		return []Series{{Metric: "rtt_ms", Unit: "ms"}, {Metric: "loss_pct", Unit: "%"}, {Metric: "hops", Unit: ""}, {Metric: "path_changed", Unit: ""}}
	case CheckSNMP:
		return []Series{{Metric: "response_ms", Unit: "ms"}, {Metric: "uptime_s", Unit: "s"}}
	case CheckSNMPIf:
		return []Series{{Metric: "in_bps", Unit: "bit/s"}, {Metric: "out_bps", Unit: "bit/s"}, {Metric: "in_err", Unit: "/s"}, {Metric: "out_err", Unit: "/s"}}
	case CheckSNMPCPU:
		return []Series{{Metric: "cpu_pct", Unit: "%"}}
	case CheckSNMPStor:
		return []Series{{Metric: "used_pct", Unit: "%"}, {Metric: "used_b", Unit: "B"}}
	case CheckSNMPOID:
		return []Series{{Metric: "value", Unit: p.Unit}}
	case CheckSNMPSupply:
		return []Series{{Metric: "level_pct", Unit: "%"}}
	case CheckSNMPUPS:
		return []Series{{Metric: "charge_pct", Unit: "%"}, {Metric: "runtime_min", Unit: "min"}, {Metric: "on_battery", Unit: ""}, {Metric: "load_pct", Unit: "%"}}
	case CheckAgent:
		return []Series{{Metric: "uptime_s", Unit: "s"}, {Metric: "clock_offset_s", Unit: "s"}}
	case CheckSNMPClock:
		return []Series{{Metric: "clock_offset_s", Unit: "s"}, {Metric: "stratum", Unit: ""}}
	case CheckNTP:
		return []Series{{Metric: "clock_offset_s", Unit: "s"}, {Metric: "stratum", Unit: ""}, {Metric: "response_ms", Unit: "ms"}}
	case CheckSNMPSTP:
		return []Series{{Metric: "topology_changes", Unit: "/h"}, {Metric: "root_changed", Unit: ""}, {Metric: "blocked_ports", Unit: ""}}
	case CheckSNMPPortSec, CheckPortSec:
		return []Series{{Metric: "new_violations", Unit: ""}, {Metric: "ports_shutdown", Unit: ""}, {Metric: "secure_ports", Unit: ""}}
	case CheckSNMPWLC, CheckWireless:
		return []Series{{Metric: "aps_up", Unit: ""}, {Metric: "aps_down", Unit: ""}, {Metric: "clients", Unit: ""}}
	case CheckAgentCPU:
		return []Series{{Metric: "cpu_pct", Unit: "%"}, {Metric: "load1", Unit: ""}}
	case CheckAgentMem:
		return []Series{{Metric: "mem_pct", Unit: "%"}, {Metric: "swap_pct", Unit: "%"}, {Metric: "mem_used_b", Unit: "B"}}
	case CheckAgentDisk:
		return []Series{{Metric: "used_pct", Unit: "%"}, {Metric: "used_b", Unit: "B"}}
	case CheckAgentNet:
		return []Series{{Metric: "in_bps", Unit: "bit/s"}, {Metric: "out_bps", Unit: "bit/s"}, {Metric: "in_err", Unit: "/s"}, {Metric: "out_err", Unit: "/s"}}
	case CheckAgentService:
		return []Series{{Metric: "running", Unit: ""}}
	case CheckAgentProcess:
		return []Series{{Metric: "count", Unit: ""}, {Metric: "cpu_pct", Unit: "%"}, {Metric: "mem_b", Unit: "B"}}
	case CheckHTTP:
		return []Series{{Metric: "response_ms", Unit: "ms"}, {Metric: "status_code", Unit: ""}, {Metric: "cert_days", Unit: "d"}}
	case CheckTLS:
		return []Series{{Metric: "cert_days", Unit: "d"}, {Metric: "handshake_ms", Unit: "ms"}}
	case CheckDNS:
		return []Series{{Metric: "response_ms", Unit: "ms"}}
	case CheckPostgres, CheckMySQL:
		return []Series{{Metric: "response_ms", Unit: "ms"}, {Metric: "connections", Unit: ""}}
	case CheckRouterOS:
		return []Series{{Metric: "cpu_pct", Unit: "%"}, {Metric: "mem_pct", Unit: "%"}, {Metric: "uptime_s", Unit: "s"}, {Metric: "temperature", Unit: "°C"}}
	case CheckJSON:
		return []Series{{Metric: "value", Unit: p.Unit}, {Metric: "response_ms", Unit: "ms"}}
	case CheckScenario:
		return []Series{{Metric: "response_ms", Unit: "ms"}, {Metric: "steps_ok", Unit: ""}}
	case CheckSSH:
		return []Series{{Metric: "cpu_pct", Unit: "%"}, {Metric: "load1", Unit: ""}, {Metric: "mem_pct", Unit: "%"}, {Metric: "swap_pct", Unit: "%"}, {Metric: "mem_used_b", Unit: "B"}, {Metric: "used_pct", Unit: "%"}, {Metric: "uptime_s", Unit: "s"}}
	case CheckWinRM:
		return []Series{{Metric: "cpu_pct", Unit: "%"}, {Metric: "mem_pct", Unit: "%"}, {Metric: "swap_pct", Unit: "%"}, {Metric: "mem_used_b", Unit: "B"}, {Metric: "used_pct", Unit: "%"}, {Metric: "uptime_s", Unit: "s"}}
	case CheckHypervisor:
		return []Series{{Metric: "cpu_pct", Unit: "%"}, {Metric: "mem_pct", Unit: "%"}, {Metric: "ds_used_pct", Unit: "%"}, {Metric: "vms_running", Unit: ""}, {Metric: "vms_total", Unit: ""}, {Metric: "hosts_down", Unit: ""}}
	}
	return nil
}

var unitRE = regexp.MustCompile(`^[\p{L}\p{N}%/°. ]{0,16}$`)

func (in *CheckInput) clean() error {
	if in.FormErr != nil {
		return in.FormErr
	}
	if metricsOf(in.Type, in.Params) == nil {
		return errors.New("unknown check type")
	}
	if in.IntervalS == 0 && in.Type == CheckTrace {
		in.IntervalS = 300 // a path changes seldom; every run is kept for 30 days
	}
	if in.IntervalS == 0 {
		in.IntervalS = 60
	}
	if in.IntervalS < 10 || in.IntervalS > 3600 {
		return errors.New("the interval must be 10–3600 seconds")
	}
	p := &in.Params
	if p.TimeoutMS == 0 {
		p.TimeoutMS = 2000
	}
	if p.TimeoutMS < 100 || p.TimeoutMS > 30000 {
		return errors.New("the timeout must be 100–30000 ms")
	}
	switch in.Type {
	case CheckICMP:
		if p.Count == 0 {
			p.Count = 3
		}
		if p.Count < 1 || p.Count > 20 {
			return errors.New("the number of pings must be 1–20")
		}
		p.Port = 0
		if strings.TrimSpace(in.Name) == "" {
			in.Name = "Ping"
		}
	case CheckTrace:
		if p.Count == 0 {
			p.Count = 3
		}
		if p.MaxHops == 0 {
			p.MaxHops = 30
		}
		if p.Count < 1 || p.Count > 10 {
			return errors.New("the probes per hop must be 1–10")
		}
		if p.MaxHops < 1 || p.MaxHops > 64 {
			return errors.New("the hops must be 1–64")
		}
		if in.IntervalS < 60 {
			return errors.New("a network path is traced at most once a minute")
		}
		if p.Count*p.TimeoutMS > in.IntervalS*1000/2 {
			return errors.New("the probes per hop times the timeout must fit in half the interval")
		}
		*p = CheckParams{TimeoutMS: p.TimeoutMS, Count: p.Count, MaxHops: p.MaxHops}
		if strings.TrimSpace(in.Name) == "" {
			in.Name = "Network path"
		}
	case CheckTCP:
		if p.Port < 1 || p.Port > 65535 {
			return errors.New("the port must be 1–65535")
		}
		p.Count = 0
		if strings.TrimSpace(in.Name) == "" {
			in.Name = "TCP " + strconv.Itoa(p.Port)
		}
	case CheckHTTP, CheckTLS, CheckDNS, CheckNTP, CheckPostgres, CheckMySQL, CheckRouterOS, CheckJSON, CheckHypervisor, CheckScenario, CheckSSH, CheckWinRM, CheckPortSec, CheckWireless:
		if err := p.cleanService(in.Type); err != nil {
			return err
		}
		if strings.TrimSpace(in.Name) == "" {
			in.Name = p.defaultName(in.Type)
		}
		in.Name = truncate(strings.Join(strings.Fields(in.Name), " "), 95)
	case CheckAgent, CheckAgentCPU, CheckAgentMem, CheckAgentDisk, CheckAgentNet, CheckAgentService, CheckAgentProcess:
		keep := CheckParams{TimeoutMS: p.TimeoutMS, IfIndex: p.IfIndex, IfName: truncate(p.IfName, 95), Descr: truncate(strings.TrimSpace(p.Descr), 95)}
		switch {
		case in.Type == CheckAgentNet && p.IfIndex < 1, (in.Type == CheckAgentDisk || in.Type == CheckAgentService || in.Type == CheckAgentProcess) && keep.Descr == "":
			return errors.New("the agent check misses its interface, drive or service")
		}
		*p = keep
		if strings.TrimSpace(in.Name) == "" {
			in.Name = map[string]string{CheckAgent: "Agent", CheckAgentCPU: "CPU", CheckAgentMem: "Memory"}[in.Type]
			if in.Name == "" {
				in.Name = p.IfName + p.Descr
			}
		}
		in.Name = truncate(strings.Join(strings.Fields(in.Name), " "), 95)
	default: // SNMP
		p.Count, p.Port = 0, 0
		if err := p.cleanSNMP(in.Type); err != nil {
			return err
		}
		if strings.TrimSpace(in.Name) == "" {
			switch in.Type {
			case CheckSNMP:
				in.Name = "SNMP"
			case CheckSNMPIf:
				in.Name = p.IfName
			case CheckSNMPCPU:
				in.Name = "CPU"
			case CheckSNMPStor:
				in.Name = p.Descr
			case CheckSNMPOID:
				in.Name = "OID " + p.OID
			case CheckSNMPSupply:
				in.Name = p.Descr
				if in.Name == "" {
					in.Name = "Supply " + p.OID
				}
			case CheckSNMPUPS:
				in.Name = "UPS"
			case CheckSNMPClock:
				in.Name = "Clock"
			case CheckSNMPSTP:
				in.Name = "Spanning tree"
			case CheckSNMPPortSec:
				in.Name = "Port security"
			case CheckSNMPWLC:
				in.Name = "Wireless controller"
			}
		}
		in.Name = truncate(strings.Join(strings.Fields(in.Name), " "), 95)
	}
	var err error
	in.Name, err = cleanName(in.Name)
	return err
}

// CreateCheck adds a check with its series.
func (s *Store) CreateCheck(ctx context.Context, deviceID int64, in CheckInput) (int64, error) {
	if err := in.clean(); err != nil {
		return 0, err
	}
	if in.Type == CheckHypervisor && in.Params.Secret == "" {
		return 0, errors.New("enter the password or token")
	}
	if HasSecret(in.Type) {
		s.sealCheckSecret(&in.Params, "")
	}
	raw, _ := json.Marshal(in.Params) // #nosec G117 -- Secret is sealed above
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	var id int64
	err = tx.QueryRow(ctx, `INSERT INTO checks(device_id, type, name, params, interval_s, paused, status_since) VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id`,
		deviceID, in.Type, in.Name, raw, in.IntervalS, in.Paused, s.now()).Scan(&id)
	if isFK(err) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	for _, m := range metricsOf(in.Type, in.Params) {
		if _, err := tx.Exec(ctx, `INSERT INTO series(check_id, metric, unit) VALUES($1,$2,$3)`, id, m.Metric, m.Unit); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return id, s.RefreshDeviceStatus(ctx, deviceID)
}

// UpdateCheck changes the settings of a check (not its type).
func (s *Store) UpdateCheck(ctx context.Context, id int64, in CheckInput) error {
	c, err := s.CheckByID(ctx, id)
	if err != nil {
		return err
	}
	in.Type = c.Type
	if (IsSNMP(c.Type) && c.Type != CheckSNMPOID) || IsAgent(c.Type) {
		// what discovery set (interface, storage) is not in the settings form
		p := c.Params
		p.TimeoutMS = in.Params.TimeoutMS
		in.Params = p
	}
	if err := in.clean(); err != nil {
		return err
	}
	if HasSecret(in.Type) {
		keep := c.Params.Secret
		if secretHosts(in.Type, in.Params) != secretHosts(c.Type, c.Params) {
			keep = "" // another address: the old password is not sent there
		}
		s.sealCheckSecret(&in.Params, keep)
	}
	if in.Type == CheckSSH && in.Params.HostKey == "" && !in.NewKey {
		in.Params.HostKey = c.Params.HostKey
	}
	raw, _ := json.Marshal(in.Params) // #nosec G117 -- Secret is sealed above
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// pausing and unpausing clear the last result (see pauseChecks)
	if _, err := tx.Exec(ctx, `UPDATE checks SET name=$2, params=$3, interval_s=$4, paused=$5,
		status=CASE WHEN paused=$5 THEN status ELSE 'unknown' END, status_since=CASE WHEN paused=$5 THEN status_since ELSE $6 END,
		last_run=CASE WHEN paused=$5 THEN last_run END, last_text=CASE WHEN paused=$5 THEN last_text ELSE '' END,
		last_values=CASE WHEN paused=$5 THEN last_values ELSE '{}' END WHERE id=$1`,
		id, in.Name, raw, in.IntervalS, in.Paused, s.now()); err != nil {
		return err
	}
	for _, m := range metricsOf(in.Type, in.Params) { // the unit of a value is a setting
		if _, err := tx.Exec(ctx, `UPDATE series SET unit=$3 WHERE check_id=$1 AND metric=$2 AND unit<>$3`, id, m.Metric, m.Unit); err != nil {
			return err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	return s.refreshStatus(ctx, c.DeviceID, in.Paused && !c.Paused && c.Status == StatusDown)
}

// DeleteCheck removes a check; it returns its series for the sample store.
func (s *Store) DeleteCheck(ctx context.Context, id int64) ([]int32, error) {
	c, err := s.CheckByID(ctx, id)
	if err != nil {
		return nil, err
	}
	ids, err := s.seriesOf(ctx, `SELECT id FROM series WHERE check_id=$1`, id)
	if err != nil {
		return nil, err
	}
	if _, err := s.db.Exec(ctx, `DELETE FROM checks WHERE id=$1`, id); err != nil {
		return nil, err
	}
	if c.Type == CheckHypervisor {
		_, _ = s.db.Exec(ctx, `DELETE FROM hv_inventory WHERE device_id=$1 AND source<>'hyperv' AND NOT EXISTS (SELECT 1 FROM checks WHERE device_id=$1 AND type=$2)`, c.DeviceID, CheckHypervisor)
	}
	return ids, s.refreshStatus(ctx, c.DeviceID, !c.Paused && c.Status == StatusDown)
}

// CheckResult is the outcome of one run.
type CheckResult struct {
	CheckID int64
	At      time.Time
	Status  string             // up or down
	Text    string             // short human summary ("1.2 ms, 0% loss", "connection refused")
	Values  map[string]float64 // latest value per metric
	Path    []PathHop          `json:",omitempty"` // a traceroute: its hops, kept as path history
	Switch  *SwitchDetail      `json:",omitempty"` // spanning tree, port security, access points
}

// StatusChange is a check that went up or down.
type StatusChange struct {
	CheckID, DeviceID int64
	From, To          string
	At                time.Time
	Text              string
}

// truncate limits a text for the database: valid UTF-8 without NUL, also
// when it is short.
func truncate(s string, n int) string { return textcut.Short(s, n) }

// SeriesUnit returns the unit of a series (and whether it exists).
func (s *Store) SeriesUnit(ctx context.Context, id int32) (string, error) {
	var u string
	err := s.db.QueryRow(ctx, `SELECT unit FROM series WHERE id=$1`, id).Scan(&u)
	return u, notFound(err)
}

func (p *CheckParams) cleanSNMP(typ string) error {
	keep := CheckParams{TimeoutMS: p.TimeoutMS}
	switch typ {
	case CheckSNMP, CheckSNMPCPU:
	case CheckSNMPIf:
		if p.IfIndex < 1 {
			return errors.New("choose an interface")
		}
		keep.IfIndex, keep.IfName, keep.IfGone = p.IfIndex, CleanIfName(p.IfName), p.IfGone
		if keep.IfName == "" {
			keep.IfName = "if" + strconv.Itoa(p.IfIndex)
		}
	case CheckSNMPStor:
		if p.Index < 1 {
			return errors.New("choose a storage")
		}
		keep.Index, keep.Descr = p.Index, truncate(strings.TrimSpace(p.Descr), 95)
	case CheckSNMPSupply:
		o, err := snmp.ParseOID(p.OID)
		if err != nil || len(o) != 2 {
			return errors.New("choose a printer supply")
		}
		keep.OID, keep.Descr = o.String(), truncate(strings.TrimSpace(p.Descr), 95)
	case CheckSNMPUPS, CheckSNMPClock, CheckSNMPPortSec, CheckSNMPWLC:
	case CheckSNMPSTP:
		keep.Root = truncate(strings.TrimSpace(p.Root), 64)
	case CheckSNMPOID:
		o, err := snmp.ParseOID(p.OID)
		if err != nil {
			return errors.New("enter a numeric OID such as 1.3.6.1.2.1.1.3.0")
		}
		keep.OID, keep.Rate = o.String(), p.Rate
		keep.Unit = strings.TrimSpace(p.Unit)
		if !unitRE.MatchString(keep.Unit) {
			return errors.New("the unit may have up to 16 letters, digits, % / ° or spaces")
		}
		keep.Scale = p.Scale
		if keep.Scale == 1 {
			keep.Scale = 0
		}
		if keep.Scale < 0 || keep.Scale > 1e12 || (keep.Scale != 0 && keep.Scale < 1e-12) {
			return errors.New("the multiplier must be a positive number")
		}
	default:
		return errors.New("unknown check type")
	}
	*p = keep
	return nil
}

// SetCheckHostKey saves the SSH host key a check saw first; false when the
// check was changed while it ran (another host or port, or it has a key by
// now). What a person saved meanwhile stays as it is.
func (s *Store) SetCheckHostKey(ctx context.Context, ran *Check, key string) (bool, error) {
	t, err := s.db.Exec(ctx, `UPDATE checks SET params=jsonb_set(params, '{host_key}', to_jsonb($2::text))
		WHERE id=$1 AND COALESCE(params->>'host_key', '')='' AND COALESCE((params->>'port')::int, 0)=$3
		AND EXISTS (SELECT 1 FROM devices d WHERE d.id=device_id AND d.address=$4)`, ran.ID, key, ran.Params.Port, ran.Address)
	return t.RowsAffected() > 0, err
}

// UpdateCheckParams lets the poller save what it learned.
func (s *Store) UpdateCheckParams(ctx context.Context, id int64, p CheckParams) error {
	raw, _ := json.Marshal(p) // #nosec G117 -- params as loaded: Secret stays sealed
	_, err := s.db.Exec(ctx, `UPDATE checks SET params=$2 WHERE id=$1`, id, raw)
	return err
}

// CleanIfName is an interface name as a check keeps it.
func CleanIfName(s string) string { return truncate(strings.TrimSpace(s), 95) }

// SetCheckIndex moves an interface or storage check to the index its
// interface or storage has after the device renumbered them (the name stays
// the key); false when nothing changed: it has that index already, or
// watches another one by now. An interface that was gone is back.
func (s *Store) SetCheckIndex(ctx context.Context, id int64, name string, index int) (bool, error) {
	if name == "" || index < 1 || index > math.MaxInt32 {
		return false, nil
	}
	t, err := s.db.Exec(ctx, `UPDATE checks SET params=CASE type WHEN $3 THEN jsonb_set(params, '{index}', to_jsonb($5::int))
			ELSE jsonb_set(params - 'if_gone', '{if_index}', to_jsonb($5::int)) END
		WHERE id=$1 AND (type IN ($2, $6) AND params->>'if_name'=$4 AND (params->'if_index' IS DISTINCT FROM to_jsonb($5::int) OR params ? 'if_gone')
			OR type=$3 AND params->>'descr'=$4 AND params->'index' IS DISTINCT FROM to_jsonb($5::int))`, id, CheckSNMPIf, CheckSNMPStor, name, index, CheckAgentNet)
	return t.RowsAffected() > 0, err
}

// stpRootRE is a root bridge as a check keeps it: a bridge id, or the hashes
// of the roots of the VLAN trees.
var stpRootRE = regexp.MustCompile(`^[0-9A-Za-z#=,:/.-]+$`)

// SetCheckRoot stores the root bridge a spanning tree check saw last; false
// when nothing changed.
func (s *Store) SetCheckRoot(ctx context.Context, id int64, root string) (bool, error) {
	if len(root) > 4096 || !stpRootRE.MatchString(root) {
		return false, nil
	}
	t, err := s.db.Exec(ctx, `UPDATE checks SET params=jsonb_set(params, '{root}', to_jsonb($3::text)) WHERE id=$1 AND type=$2 AND params->>'root' IS DISTINCT FROM $3`, id, CheckSNMPSTP, root)
	return t.RowsAffected() > 0, err
}

// DevicesWithSNMP lists the devices that have an SNMP profile (the poller
// refreshes their facts and interfaces).
func (s *Store) DevicesWithSNMP(ctx context.Context) ([]*Device, error) {
	return s.Devices(ctx, DeviceFilter{SNMPOnly: true})
}

// Clean validates a check and fills in defaults (the name), as saving would.
func (in *CheckInput) Clean() error { return in.clean() }

// WebLink is a further web page of a device (a second address, iDRAC …).
type WebLink struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}

// cleanWebLinks drops empty rows, checks the rest (http/https only, at
// most 8) and names a link without a name after its host.
func cleanWebLinks(in []WebLink) ([]WebLink, error) {
	out := []WebLink{}
	for _, l := range in {
		l.Name, l.URL = strings.TrimSpace(l.Name), strings.TrimSpace(l.URL)
		if l.URL == "" {
			if l.Name != "" {
				return nil, errors.New("a web link needs an address")
			}
			continue
		}
		u, err := url.Parse(l.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || len(l.URL) > 500 {
			return nil, errors.New("the web address must start with http:// or https://")
		}
		if l.Name == "" {
			l.Name = u.Host
		}
		if l.Name, err = cleanLabel(l.Name, 60); err != nil {
			return nil, errors.New("the name of a link can have at most 60 characters on one line")
		}
		out = append(out, l)
	}
	if len(out) > 8 {
		return nil, errors.New("a device can have at most 8 more web links")
	}
	return out, nil
}

func webLinksJSON(l []WebLink) []byte {
	if len(l) == 0 {
		return []byte("[]")
	}
	b, _ := json.Marshal(l)
	return b
}

// SetGroupSLA sets the availability target of a group (0 = none).
func (s *Store) SetGroupSLA(ctx context.Context, id int64, target float64) error {
	if target != 0 && !(target >= 50 && target <= 100) { // (not a number, too)
		return errors.New("the SLA target is a percentage between 50 and 100")
	}
	tag, err := s.db.Exec(ctx, `UPDATE device_groups SET sla_target=$2 WHERE id=$1`, id, target)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// SeriesID is the series of a check's metric (ErrNotFound: nothing stored yet).
func (s *Store) SeriesID(ctx context.Context, checkID int64, metric string) (int32, error) {
	var id int32
	err := s.db.QueryRow(ctx, `SELECT id FROM series WHERE check_id=$1 AND metric=$2`, checkID, metric).Scan(&id)
	return id, notFound(err)
}
