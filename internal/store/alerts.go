package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Severities, least severe first.
const (
	SeverityInfo     = "info"
	SeverityWarning  = "warning"
	SeverityCritical = "critical"
)

// Severities lists the severities, least severe first.
var Severities = []string{SeverityInfo, SeverityWarning, SeverityCritical}

// SeverityRank orders severities (higher is worse; -1 unknown).
func SeverityRank(s string) int { return slices.Index(Severities, s) }

// Trigger kinds.
const (
	TriggerDeviceDown = "device_down"
	TriggerCheckDown  = "check_down"
	TriggerMetric     = "metric"
	TriggerHADegraded = "ha_degraded" // a HA group of a map runs on fewer members than it has
	TriggerForecast   = "forecast"    // a value's trend reaches a threshold within for_s seconds
	TriggerNoData     = "nodata"      // a check got no new value for for_s seconds
	TriggerAnomaly    = "anomaly"     // a value far from what is usual for that hour of the week
)

// checkParent refuses a parent that is the device itself or depends on it.
func (s *Store) checkParent(ctx context.Context, id, parent int64) error {
	for p, n := parent, 0; p != 0; n++ {
		if p == id {
			return errors.New("a device cannot depend on itself or on a device that depends on it")
		}
		if n > 100 {
			return errors.New("the dependency chain is too long")
		}
		err := s.db.QueryRow(ctx, `SELECT COALESCE(parent_id,0) FROM devices WHERE id=$1`, p).Scan(&p)
		if errors.Is(err, pgx.ErrNoRows) {
			return errors.New("the group, SNMP profile or parent device does not exist")
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// ---- triggers

// Trigger turns check results into problems.
type Trigger struct {
	ID         int64
	Name       string
	Kind       string
	CheckTypes []string
	Metric     string
	Op         string
	Threshold  float64
	ForS       int
	Severity   string
	GroupID    int64 // 0 = every group
	Group      string
	DeviceID   int64 // 0 = every device
	Device     string
	CheckID    int64 // 0 = every check that fits
	Check      string
	Enabled    bool
	CreatedAt  time.Time
}

// TriggerInput is what the trigger form sets.
type TriggerInput struct {
	Name       string
	Kind       string
	CheckTypes []string
	Metric     string
	Op         string
	Threshold  float64
	ForS       int
	Severity   string
	GroupID    int64
	DeviceID   int64
	CheckID    int64 // one check only (its device is set from it)
	Enabled    bool
}

// TriggerMetrics are the metrics a metric trigger can watch, with the
// check types that have them.
func TriggerMetrics() map[string][]string {
	out := map[string][]string{}
	for _, t := range allCheckTypes {
		for _, m := range metricsOf(t, CheckParams{}) {
			out[m.Metric] = append(out[m.Metric], t)
		}
	}
	return out
}

var allCheckTypes = []string{CheckICMP, CheckTCP, CheckTrace, CheckSNMP, CheckSNMPIf, CheckSNMPCPU, CheckSNMPStor, CheckSNMPOID, CheckSNMPSupply, CheckSNMPUPS,
	CheckSNMPClock, CheckSNMPSTP, CheckSNMPPortSec, CheckSNMPWLC, CheckNTP, CheckPortSec, CheckWireless,
	CheckAgent, CheckAgentCPU, CheckAgentMem, CheckAgentDisk, CheckAgentNet, CheckAgentService, CheckAgentProcess,
	CheckHTTP, CheckScenario, CheckTLS, CheckDNS, CheckPostgres, CheckMySQL, CheckRouterOS, CheckJSON, CheckHypervisor, CheckSSH, CheckWinRM}

// MetricUnit is the unit of a metric of a check type ("" when unknown).
func MetricUnit(typ, metric string, p CheckParams) string {
	for _, m := range metricsOf(typ, p) {
		if m.Metric == metric {
			return m.Unit
		}
	}
	return ""
}

// HasMetric reports whether checks of a type have a metric.
func HasMetric(typ, metric string, p CheckParams) bool {
	return slices.ContainsFunc(metricsOf(typ, p), func(m Series) bool { return m.Metric == metric })
}

func (in *TriggerInput) clean() error {
	var err error
	if in.Name, err = cleanName(in.Name); err != nil {
		return err
	}
	if SeverityRank(in.Severity) < 0 {
		return errors.New("unknown severity")
	}
	if math.IsNaN(in.Threshold) || math.IsInf(in.Threshold, 0) {
		return errors.New("the threshold must be a number")
	}
	if in.Kind != TriggerForecast && (in.ForS < 0 || in.ForS > 86400) {
		return errors.New("the delay must be 0–86400 seconds")
	}
	if in.CheckID != 0 {
		in.GroupID = 0 // the device comes from the check
	}
	if in.GroupID != 0 && in.DeviceID != 0 {
		return errors.New("choose a group or a device, not both")
	}
	if in.Kind == TriggerDeviceDown || in.Kind == TriggerHADegraded || in.Kind == TriggerLog {
		in.CheckID = 0
	}
	if in.Metric == "value" && in.CheckID == 0 && (in.Kind == TriggerMetric || in.Kind == TriggerForecast) {
		return errors.New("an SNMP OID value has its own unit: add the trigger from the check on the device page")
	}
	switch in.Kind {
	case TriggerDeviceDown, TriggerCheckDown, TriggerHADegraded:
		in.Metric, in.Op, in.Threshold = "", ">", 0
		if in.Kind != TriggerCheckDown {
			in.CheckTypes = nil
		}
	case TriggerNoData:
		in.Metric, in.Op, in.Threshold = "", ">", 0
		if in.ForS < 120 {
			return errors.New("no data needs at least 2 minutes")
		}
		for _, t := range in.CheckTypes {
			if !slices.Contains(allCheckTypes, t) {
				return errors.New("unknown check type")
			}
		}
		slices.Sort(in.CheckTypes)
		in.CheckTypes = slices.Compact(in.CheckTypes)
		if in.CheckTypes == nil {
			in.CheckTypes = []string{}
		}
		return nil
	case TriggerLog:
		// metric: the text to look for; threshold: the least important level;
		// check types: syslog and/or trap; for: how long the problem stays
		in.Metric = strings.TrimSpace(in.Metric)
		if in.Metric == "" || len(in.Metric) > 200 {
			return errors.New("enter the text to look for in the messages (1–200 characters)")
		}
		if in.Threshold < 0 || in.Threshold > 7 {
			in.Threshold = 7
		}
		in.Threshold = math.Trunc(in.Threshold)
		in.Op = ">"
		for _, t := range in.CheckTypes {
			if t != LogSyslog && t != LogTrap && t != LogAgent {
				return errors.New("unknown message source")
			}
		}
		if in.ForS < 60 {
			in.ForS = 900
		}
		return nil
	case TriggerAnomaly:
		// op: above, below or either (<>); threshold: how many typical
		// deviations from the usual value count as unusual
		types, ok := TriggerMetrics()[in.Metric]
		if !ok {
			return errors.New("choose the value to watch")
		}
		if in.Op != ">" && in.Op != "<" && in.Op != "<>" {
			return errors.New("the condition must be above, below or either")
		}
		if math.IsNaN(in.Threshold) || in.Threshold < 1.5 || in.Threshold > 10 {
			return errors.New("the sensitivity must be 1.5–10 deviations")
		}
		for _, t := range in.CheckTypes {
			if !slices.Contains(types, t) {
				return fmt.Errorf("checks of type %s have no such value", t)
			}
		}
	case TriggerMetric, TriggerForecast:
		if in.Kind == TriggerForecast && (in.ForS < 3600 || in.ForS > 365*86400) {
			return errors.New("the forecast must look 1–365 days ahead")
		}
		types, ok := TriggerMetrics()[in.Metric]
		if !ok {
			return errors.New("choose the value to watch")
		}
		if in.Op != ">" && in.Op != "<" {
			return errors.New("the condition must be above or below")
		}
		if math.IsNaN(in.Threshold) || math.IsInf(in.Threshold, 0) {
			return errors.New("the threshold must be a number")
		}
		for _, t := range in.CheckTypes {
			if !slices.Contains(types, t) {
				return fmt.Errorf("checks of type %s have no such value", t)
			}
		}
	default:
		return errors.New("unknown trigger kind")
	}
	for _, t := range in.CheckTypes {
		if !slices.Contains(allCheckTypes, t) {
			return errors.New("unknown check type")
		}
	}
	slices.Sort(in.CheckTypes)
	in.CheckTypes = slices.Compact(in.CheckTypes)
	if in.CheckTypes == nil {
		in.CheckTypes = []string{}
	}
	return nil
}

const triggerCols = `t.id, t.name, t.kind, t.check_types, t.metric, t.op, t.threshold, t.for_s, t.severity, COALESCE(t.group_id,0), COALESCE(g.name,''),
	COALESCE(t.device_id,0), COALESCE(d.name,''), COALESCE(t.check_id,0), COALESCE(c.name,''), t.enabled, t.created_at`

const triggerFrom = ` FROM triggers t LEFT JOIN device_groups g ON g.id=t.group_id LEFT JOIN devices d ON d.id=t.device_id LEFT JOIN checks c ON c.id=t.check_id`

func scanTrigger(row pgx.Row) (*Trigger, error) {
	t := &Trigger{}
	err := row.Scan(&t.ID, &t.Name, &t.Kind, &t.CheckTypes, &t.Metric, &t.Op, &t.Threshold, &t.ForS, &t.Severity, &t.GroupID, &t.Group, &t.DeviceID, &t.Device, &t.CheckID, &t.Check, &t.Enabled, &t.CreatedAt)
	return t, err
}

// Triggers lists the triggers.
func (s *Store) Triggers(ctx context.Context) ([]*Trigger, error) {
	rows, err := s.db.Query(ctx, `SELECT `+triggerCols+triggerFrom+`
		ORDER BY array_position(ARRAY['device_down','check_down','metric','forecast'], t.kind), lower(t.name), t.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Trigger
	for rows.Next() {
		t, err := scanTrigger(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// TriggerByID loads a trigger.
func (s *Store) TriggerByID(ctx context.Context, id int64) (*Trigger, error) {
	t, err := scanTrigger(s.db.QueryRow(ctx, `SELECT `+triggerCols+triggerFrom+` WHERE t.id=$1`, id))
	return t, notFound(err)
}

// CreateTrigger adds a trigger.
func (s *Store) CreateTrigger(ctx context.Context, in TriggerInput) (int64, error) {
	if err := s.triggerCheck(ctx, &in); err != nil {
		return 0, err
	}
	if err := in.clean(); err != nil {
		return 0, err
	}
	var id int64
	err := s.db.QueryRow(ctx, `INSERT INTO triggers(name, kind, check_types, metric, op, threshold, for_s, severity, group_id, device_id, check_id, enabled)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING id`,
		in.Name, in.Kind, in.CheckTypes, in.Metric, in.Op, in.Threshold, in.ForS, in.Severity, nullID(in.GroupID), nullID(in.DeviceID), nullID(in.CheckID), in.Enabled).Scan(&id)
	if isFK(err) {
		return 0, errors.New("the group or device does not exist")
	}
	return id, err
}

// UpdateTrigger changes a trigger.
func (s *Store) UpdateTrigger(ctx context.Context, id int64, in TriggerInput) error {
	if err := s.triggerCheck(ctx, &in); err != nil {
		return err
	}
	if err := in.clean(); err != nil {
		return err
	}
	tag, err := s.db.Exec(ctx, `UPDATE triggers SET name=$2, kind=$3, check_types=$4, metric=$5, op=$6, threshold=$7, for_s=$8, severity=$9, group_id=$10, device_id=$11, check_id=$12, enabled=$13 WHERE id=$1`,
		id, in.Name, in.Kind, in.CheckTypes, in.Metric, in.Op, in.Threshold, in.ForS, in.Severity, nullID(in.GroupID), nullID(in.DeviceID), nullID(in.CheckID), in.Enabled)
	if isFK(err) {
		return errors.New("the group or device does not exist")
	}
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// DeleteTrigger removes a trigger; its open problems resolve on the next
// evaluation.
func (s *Store) DeleteTrigger(ctx context.Context, id int64) error {
	tag, err := s.db.Exec(ctx, `DELETE FROM triggers WHERE id=$1`, id)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// ---- what the alert engine looks at

// AlertDevice is a device as the alert engine sees it.
type AlertDevice struct {
	ID          int64
	Name        string
	Address     string
	GroupID     int64
	Parent      int64
	Paused      bool
	Status      string
	StatusSince time.Time
}

// AlertCheck is a check as the alert engine sees it.
type AlertCheck struct {
	ID          int64
	DeviceID    int64
	Type        string
	Name        string
	Params      CheckParams
	IntervalS   int
	Paused      bool
	Status      string
	StatusSince time.Time
	LastText    string
	Values      map[string]float64
	LastRun     *time.Time // the last result (nil: none yet)
	Remote      bool       // a remote collector runs it, whose results can come late
}

// AlertInputs loads every device and check for one evaluation.
func (s *Store) AlertInputs(ctx context.Context) ([]AlertDevice, []AlertCheck, error) {
	rows, err := s.db.Query(ctx, `SELECT id, name, address, COALESCE(group_id,0), COALESCE(parent_id,0), paused, status, status_since FROM devices`)
	if err != nil {
		return nil, nil, err
	}
	var devs []AlertDevice
	for rows.Next() {
		var d AlertDevice
		if err := rows.Scan(&d.ID, &d.Name, &d.Address, &d.GroupID, &d.Parent, &d.Paused, &d.Status, &d.StatusSince); err != nil {
			rows.Close()
			return nil, nil, err
		}
		devs = append(devs, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	rows, err = s.db.Query(ctx, `SELECT c.id, c.device_id, c.type, c.name, c.params, c.interval_s, c.paused, c.status, c.status_since, c.last_text, c.last_values, c.last_run, d.collector_id IS NOT NULL
		FROM checks c JOIN devices d ON d.id=c.device_id`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var cs []AlertCheck
	for rows.Next() {
		var c AlertCheck
		var params, vals []byte
		if err := rows.Scan(&c.ID, &c.DeviceID, &c.Type, &c.Name, &params, &c.IntervalS, &c.Paused, &c.Status, &c.StatusSince, &c.LastText, &vals, &c.LastRun, &c.Remote); err != nil {
			return nil, nil, err
		}
		_ = json.Unmarshal(params, &c.Params)
		_ = json.Unmarshal(vals, &c.Values)
		cs = append(cs, c)
	}
	return devs, cs, rows.Err()
}

// ---- problems

// Problem is a condition a trigger found.
type Problem struct {
	ID         int64
	Key        string
	TriggerID  int64
	DeviceID   int64
	Device     string
	Address    string
	CheckID    int64
	Check      string
	Severity   string
	Title      string
	Detail     string
	StartedAt  time.Time
	ResolvedAt *time.Time
	Suppressed string
	NotifiedAt *time.Time
	AckAt      *time.Time
	AckBy      string
	AckNote    string
}

// Open reports whether the problem is still on.
func (p *Problem) Open() bool { return p.ResolvedAt == nil }

// Duration is how long the problem lasted (until now while open).
func (p *Problem) Duration(now time.Time) time.Duration {
	end := now
	if p.ResolvedAt != nil {
		end = *p.ResolvedAt
	}
	return end.Sub(p.StartedAt)
}

const problemCols = `p.id, p.key, COALESCE(p.trigger_id,0), p.device_id, d.name, d.address, COALESCE(p.check_id,0), COALESCE(c.name,''), p.severity, p.title, p.detail,
	p.started_at, p.resolved_at, p.suppressed, p.notified_at, p.ack_at, p.ack_by, p.ack_note`

func scanProblem(row pgx.Row) (*Problem, error) {
	p := &Problem{}
	err := row.Scan(&p.ID, &p.Key, &p.TriggerID, &p.DeviceID, &p.Device, &p.Address, &p.CheckID, &p.Check, &p.Severity, &p.Title, &p.Detail,
		&p.StartedAt, &p.ResolvedAt, &p.Suppressed, &p.NotifiedAt, &p.AckAt, &p.AckBy, &p.AckNote)
	return p, err
}

// ProblemFilter selects problems.
type ProblemFilter struct {
	Open       bool  // only open ones (else only resolved ones)
	Suppressed bool  // include suppressed open problems
	DeviceID   int64 // 0 = all
	GroupID    int64 // devices of this group (0 = all)
	Severity   string
	Since      time.Time // resolved ones started after this
	Limit      int
}

// Problems lists problems, worst and newest first.
func (s *Store) Problems(ctx context.Context, f ProblemFilter) ([]*Problem, error) {
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 500
	}
	return s.problems(ctx, f)
}

// problems is Problems without the page limit (Limit 0: all).
func (s *Store) problems(ctx context.Context, f ProblemFilter) ([]*Problem, error) {
	rows, err := s.db.Query(ctx, `SELECT `+problemCols+` FROM problems p JOIN devices d ON d.id=p.device_id LEFT JOIN checks c ON c.id=p.check_id
		WHERE (p.resolved_at IS NULL) = $1 AND ($2 OR p.resolved_at IS NOT NULL OR p.suppressed='') AND ($3::bigint = 0 OR p.device_id=$3)
		AND ($4 = '' OR p.severity=$4) AND (p.resolved_at IS NULL OR p.started_at >= $5) AND ($7::bigint = 0 OR d.group_id=$7)
		ORDER BY CASE WHEN p.resolved_at IS NULL THEN array_position(ARRAY['critical','warning','info'], p.severity) ELSE 0 END, p.started_at DESC LIMIT NULLIF($6::bigint, 0)`,
		f.Open, f.Suppressed, f.DeviceID, f.Severity, f.Since, f.Limit, f.GroupID)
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

// ProblemByID loads a problem.
func (s *Store) ProblemByID(ctx context.Context, id int64) (*Problem, error) {
	p, err := scanProblem(s.db.QueryRow(ctx, `SELECT `+problemCols+` FROM problems p JOIN devices d ON d.id=p.device_id LEFT JOIN checks c ON c.id=p.check_id WHERE p.id=$1`, id))
	return p, notFound(err)
}

// ProblemCounts counts open problems that are not suppressed, by severity.
func (s *Store) ProblemCounts(ctx context.Context) (map[string]int, error) {
	rows, err := s.db.Query(ctx, `SELECT severity, count(*) FROM problems WHERE resolved_at IS NULL AND suppressed='' GROUP BY severity`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var sev string
		var n int
		if err := rows.Scan(&sev, &n); err != nil {
			return nil, err
		}
		out[sev] = n
	}
	return out, rows.Err()
}

// OpenProblems returns every open problem, also suppressed ones, without
// the limit of a page (for the alert engine and escalation).
func (s *Store) OpenProblems(ctx context.Context) ([]*Problem, error) {
	return s.problems(ctx, ProblemFilter{Open: true, Suppressed: true})
}

// PlannedTimes is how long each open problem was in maintenance until now.
func (s *Store) PlannedTimes(ctx context.Context, now time.Time) (map[int64]time.Duration, error) {
	rows, err := s.db.Query(ctx, `SELECT m.problem_id, sum(extract(epoch FROM COALESCE(m.to_at, $1) - m.from_at))::float8
		FROM problem_planned m JOIN problems p ON p.id=m.problem_id WHERE p.resolved_at IS NULL AND m.from_at < $1 GROUP BY m.problem_id`, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]time.Duration{}
	for rows.Next() {
		var id int64
		var sec float64
		if err := rows.Scan(&id, &sec); err != nil {
			return nil, err
		}
		out[id] = time.Duration(sec * float64(time.Second))
	}
	return out, rows.Err()
}

// NewProblem is a problem the engine opens.
type NewProblem struct {
	Key        string
	TriggerID  int64
	DeviceID   int64
	CheckID    int64
	Severity   string
	Title      string
	Detail     string
	Suppressed string
	At         time.Time
	// PlannedAt is since when it is in maintenance (zero: from its start).
	PlannedAt time.Time
}

// ProblemDetail is the detail of a problem as it is stored (cut when it is
// long): compare with it to see whether a detail changed.
func ProblemDetail(s string) string { return truncate(s, 500) }

// OpenProblem records a new problem; it returns 0 when one with the key is
// already open.
func (s *Store) OpenProblem(ctx context.Context, n NewProblem) (int64, error) {
	if n.PlannedAt.Before(n.At) {
		n.PlannedAt = n.At
	}
	var id int64
	err := s.db.QueryRow(ctx, `WITH new AS (INSERT INTO problems(key, trigger_id, device_id, check_id, severity, title, detail, suppressed, started_at)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT (key) WHERE resolved_at IS NULL DO NOTHING RETURNING id, suppressed),
		planned AS (INSERT INTO problem_planned(problem_id, from_at) SELECT id, $10::timestamptz FROM new WHERE suppressed='maintenance')
		SELECT id FROM new`,
		n.Key, nullID(n.TriggerID), n.DeviceID, nullID(n.CheckID), n.Severity, truncate(n.Title, 200), ProblemDetail(n.Detail), n.Suppressed, n.At, n.PlannedAt).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) || isFK(err) {
		return 0, nil // already open, or the device or check went away meanwhile
	}
	return id, err
}

// UpdateProblem changes what an open problem says and whether it is
// suppressed; from when to when it was in maintenance is kept for the
// availability.
func (s *Store) UpdateProblem(ctx context.Context, id int64, severity, title, detail, suppressed string) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	tag, err := tx.Exec(ctx, `UPDATE problems SET severity=$2, title=$3, detail=$4, suppressed=$5 WHERE id=$1 AND resolved_at IS NULL`,
		id, severity, truncate(title, 200), ProblemDetail(detail), suppressed)
	if err != nil || tag.RowsAffected() == 0 {
		return err
	}
	if suppressed == "maintenance" {
		_, err = tx.Exec(ctx, `INSERT INTO problem_planned(problem_id, from_at)
			SELECT $1::bigint, $2::timestamptz WHERE NOT EXISTS (SELECT 1 FROM problem_planned WHERE problem_id=$1 AND to_at IS NULL)
			ON CONFLICT (problem_id, from_at) DO UPDATE SET to_at=NULL`, id, s.now())
	} else {
		_, err = tx.Exec(ctx, `UPDATE problem_planned SET to_at=GREATEST(from_at, $2) WHERE problem_id=$1 AND to_at IS NULL`, id, s.now())
	}
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ResolveProblem closes a problem; one that was told stays marked until
// "resolved" is told too (see UntoldResolved).
func (s *Store) ResolveProblem(ctx context.Context, id int64, at time.Time) error {
	_, err := s.db.Exec(ctx, `UPDATE problems SET resolved_at=$2, resolve_untold=(notified_at IS NOT NULL) WHERE id=$1 AND resolved_at IS NULL`, id, at)
	return err
}

// OpenProblemIDs reports which of the given problems are still open.
func (s *Store) OpenProblemIDs(ctx context.Context, ids []int64) (map[int64]bool, error) {
	out := map[int64]bool{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := s.db.Query(ctx, `SELECT id FROM problems WHERE id = ANY($1) AND resolved_at IS NULL`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

// AckProblem acknowledges an open problem (someone is on it).
func (s *Store) AckProblem(ctx context.Context, id int64, user, note string) error {
	note = strings.TrimSpace(note)
	if len(note) > 500 {
		return errors.New("the note is too long")
	}
	tag, err := s.db.Exec(ctx, `UPDATE problems SET ack_at=$2, ack_by=$3, ack_note=$4 WHERE id=$1 AND resolved_at IS NULL`, id, s.now(), user, note)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// PurgeProblems deletes resolved problems older than the cut-off.
func (s *Store) PurgeProblems(ctx context.Context, before time.Time) (int64, error) {
	tag, err := s.db.Exec(ctx, `DELETE FROM problems WHERE resolved_at < $1`, before)
	return tag.RowsAffected(), err
}

// ---- maintenance

// Maintenance is a window in which problems are not sent.
type Maintenance struct {
	ID        int64
	Name      string
	StartsAt  time.Time
	EndsAt    time.Time
	DeviceIDs []int64
	GroupIDs  []int64
	CreatedBy string
	CreatedAt time.Time
	// Repeat makes the window come back every day, week or month (in the
	// server's time zone) until RepeatUntil, if set.
	Repeat      string
	RepeatUntil *time.Time
}

// Repeats of maintenance windows.
var MaintenanceRepeats = []string{"", "daily", "weekly", "monthly"}

// occurrence is the start of the k-th window of a repeating one.
func (m *Maintenance) occurrence(k int) time.Time {
	st := m.StartsAt.In(time.Local)
	switch m.Repeat {
	case "daily":
		return st.AddDate(0, 0, k)
	case "weekly":
		return st.AddDate(0, 0, 7*k)
	case "monthly":
		// AddDate would roll the 29th–31st into the next month (Jan 31 →
		// Mar 3), so such a window would skip short months: keep the day,
		// clamped to the month's last one, and the wall-clock time (time.Date
		// in the zone handles DST)
		y, mo, day := st.Date()
		last := time.Date(y, mo+time.Month(k)+1, 0, 12, 0, 0, 0, st.Location()).Day()
		return time.Date(y, mo+time.Month(k), min(day, last), st.Hour(), st.Minute(), st.Second(), st.Nanosecond(), st.Location())
	}
	return st
}

// length is how long each window lasts: what the clock on the wall says
// between the start and the end that were set. The first window itself may
// last an hour more or less, when the clock is changed in it.
func (m *Maintenance) length() time.Duration {
	wall := func(t time.Time) time.Time {
		t = t.In(time.Local)
		y, mo, d := t.Date()
		return time.Date(y, mo, d, t.Hour(), t.Minute(), t.Second(), t.Nanosecond(), time.UTC)
	}
	if d := wall(m.EndsAt).Sub(wall(m.StartsAt)); d > 0 {
		return d
	}
	return m.EndsAt.Sub(m.StartsAt) // within the hour that comes twice
}

// Window returns the start and end of the window that is on at t or comes
// next (ok false when none is left).
func (m *Maintenance) Window(t time.Time) (from, to time.Time, ok bool) {
	if m.Repeat == "" {
		return m.StartsAt, m.EndsAt, t.Before(m.EndsAt)
	}
	d := m.length()
	k := 0
	if t.After(m.StartsAt) {
		days := int(t.Sub(m.StartsAt).Hours() / 24)
		switch m.Repeat {
		case "daily":
			k = days - 1
		case "weekly":
			k = days/7 - 1
		case "monthly":
			k = days/31 - 1
		}
		k = max(k, 0)
	}
	for ; ; k++ {
		from = m.occurrence(k)
		if m.RepeatUntil != nil && from.After(*m.RepeatUntil) {
			return time.Time{}, time.Time{}, false
		}
		to = from.Add(d)
		if from.Equal(m.StartsAt) {
			to = m.EndsAt
		}
		if t.Before(to) {
			return from, to, true
		}
	}
}

// Active reports whether the window is on at t.
func (m *Maintenance) Active(t time.Time) bool {
	from, _, ok := m.Window(t)
	return ok && !t.Before(from)
}

// Over reports whether no window is left after t.
func (m *Maintenance) Over(t time.Time) bool {
	_, _, ok := m.Window(t)
	return !ok
}

// Covers reports whether the window holds the device.
func (m *Maintenance) Covers(deviceID, groupID int64) bool {
	return slices.Contains(m.DeviceIDs, deviceID) || groupID != 0 && slices.Contains(m.GroupIDs, groupID)
}

// Maintenances lists windows that end after the cut-off, soonest first. A
// repetition is over when its last window ends: that one may start up to
// repeat_until and runs its whole length, also over midnight (the length
// as Window counts it, so a change to summer time does not move it; up to two
// hours more than that of the first one, see length). Whether a window is on
// at a time is decided by Active.
func (s *Store) Maintenances(ctx context.Context, endsAfter time.Time) ([]*Maintenance, error) {
	rows, err := s.db.Query(ctx, `SELECT id, name, starts_at, ends_at, device_ids, group_ids, created_by, created_at, repeat, repeat_until FROM maintenance
		WHERE ends_at > $1 OR (repeat <> '' AND (repeat_until IS NULL OR repeat_until + make_interval(secs => EXTRACT(EPOCH FROM ends_at - starts_at)::float8 + 7200) > $1)) ORDER BY starts_at, id`, endsAfter)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Maintenance
	for rows.Next() {
		m := &Maintenance{}
		if err := rows.Scan(&m.ID, &m.Name, &m.StartsAt, &m.EndsAt, &m.DeviceIDs, &m.GroupIDs, &m.CreatedBy, &m.CreatedAt, &m.Repeat, &m.RepeatUntil); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// CreateMaintenance adds a window.
func (s *Store) CreateMaintenance(ctx context.Context, m Maintenance) (int64, error) {
	var err error
	if m.Name, err = cleanName(m.Name); err != nil {
		return 0, err
	}
	if !m.EndsAt.After(m.StartsAt) {
		return 0, errors.New("the end must be after the start")
	}
	if m.EndsAt.Sub(m.StartsAt) > 366*24*time.Hour {
		return 0, errors.New("a maintenance window can last at most a year")
	}
	if !slices.Contains(MaintenanceRepeats, m.Repeat) {
		return 0, errors.New("unknown repeat")
	}
	if period := map[string]time.Duration{"daily": 24 * time.Hour, "weekly": 7 * 24 * time.Hour, "monthly": 28 * 24 * time.Hour}[m.Repeat]; period > 0 && m.length() >= period {
		return 0, errors.New("a repeating window must be shorter than the time between two of them")
	}
	if m.Repeat == "" {
		m.RepeatUntil = nil
	} else if m.RepeatUntil != nil && m.RepeatUntil.Before(m.StartsAt) {
		return 0, errors.New("the repetition must end after the first window")
	}
	if len(m.DeviceIDs)+len(m.GroupIDs) == 0 {
		return 0, errors.New("choose at least one device or group")
	}
	if m.DeviceIDs == nil {
		m.DeviceIDs = []int64{}
	}
	if m.GroupIDs == nil {
		m.GroupIDs = []int64{}
	}
	var id int64
	err = s.db.QueryRow(ctx, `INSERT INTO maintenance(name, starts_at, ends_at, device_ids, group_ids, created_by, repeat, repeat_until) VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`,
		m.Name, m.StartsAt, m.EndsAt, m.DeviceIDs, m.GroupIDs, m.CreatedBy, m.Repeat, m.RepeatUntil).Scan(&id)
	return id, err
}

// EndMaintenance ends a running window now, or removes a planned one.
func (s *Store) EndMaintenance(ctx context.Context, id int64) (*Maintenance, error) {
	m := &Maintenance{}
	err := s.db.QueryRow(ctx, `SELECT id, name, starts_at, ends_at, repeat FROM maintenance WHERE id=$1`, id).Scan(&m.ID, &m.Name, &m.StartsAt, &m.EndsAt, &m.Repeat)
	if err != nil {
		return nil, notFound(err)
	}
	now := s.now()
	if m.StartsAt.After(now) || m.Repeat != "" { // a repetition is removed as a whole
		_, err = s.db.Exec(ctx, `DELETE FROM maintenance WHERE id=$1`, id)
	} else {
		_, err = s.db.Exec(ctx, `UPDATE maintenance SET ends_at=GREATEST(starts_at + interval '1 second', $2) WHERE id=$1`, id, now)
	}
	return m, err
}

// ---- notification channels

// Channel kinds.
const (
	ChannelEmail      = "email"
	ChannelWebhook    = "webhook"
	ChannelSlack      = "slack"
	ChannelTeams      = "teams"
	ChannelDiscord    = "discord"
	ChannelTelegram   = "telegram"
	ChannelNtfy       = "ntfy"
	ChannelPagerDuty  = "pagerduty"
	ChannelTwilio     = "twilio"
	ChannelSMSGateway = "smsgw"
)

// Channel is where problems are sent.
type Channel struct {
	ID          int64
	Name        string
	Kind        string
	Target      string // recipients (email) or the sealed URL
	Secret      string // sealed HMAC key (webhook)
	MinSeverity string
	OnResolve   bool
	Enabled     bool
	LastSent    *time.Time
	LastError   string
	CreatedAt   time.Time
	// escalation and on-call
	DelayMin  int  // tell only about problems still open after this many minutes
	RepeatMin int  // tell again every this many minutes while open (0: once)
	Days      int  // bit 0 = Monday … bit 6 = Sunday
	FromHour  int  // on duty from this hour (server time) …
	ToHour    int  // … until this hour (24 = midnight; from > to spans midnight)
	SkipAcked bool // acknowledged problems are not escalated
}

// OnDuty reports whether the channel is on duty at t (server time).
func (c *Channel) OnDuty(t time.Time) bool {
	day := (int(t.Weekday()) + 6) % 7
	h := t.Hour()
	if c.FromHour > c.ToHour { // over midnight: the night belongs to the day it started
		if h < c.ToHour {
			day = (day + 6) % 7
			return c.Days&(1<<day) != 0
		}
		return h >= c.FromHour && c.Days&(1<<day) != 0
	}
	return c.Days&(1<<day) != 0 && h >= c.FromHour && h < c.ToHour
}

// Escalates reports whether the channel waits, repeats or keeps hours.
func (c *Channel) Escalates() bool {
	return c.DelayMin > 0 || c.RepeatMin > 0 || c.Days&127 != 127 || c.FromHour != 0 || c.ToHour != 24
}

// Channels lists the channels.
func (s *Store) Channels(ctx context.Context) ([]*Channel, error) {
	rows, err := s.db.Query(ctx, `SELECT id, name, kind, target, secret, min_severity, on_resolve, enabled, last_sent, last_error, created_at,
		delay_min, repeat_min, days, from_hour, to_hour, skip_acked FROM notify_channels ORDER BY lower(name)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Channel
	for rows.Next() {
		c := &Channel{}
		if err := rows.Scan(&c.ID, &c.Name, &c.Kind, &c.Target, &c.Secret, &c.MinSeverity, &c.OnResolve, &c.Enabled, &c.LastSent, &c.LastError, &c.CreatedAt,
			&c.DelayMin, &c.RepeatMin, &c.Days, &c.FromHour, &c.ToHour, &c.SkipAcked); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// CreateChannel adds a channel (target and secret already sealed by the
// caller where needed).
func (s *Store) CreateChannel(ctx context.Context, c Channel) (int64, error) {
	var err error
	if c.Name, err = cleanName(c.Name); err != nil {
		return 0, err
	}
	if err := c.cleanDuty(); err != nil {
		return 0, err
	}
	if SeverityRank(c.MinSeverity) < 0 {
		return 0, errors.New("unknown severity")
	}
	var id int64
	err = s.db.QueryRow(ctx, `INSERT INTO notify_channels(name, kind, target, secret, min_severity, on_resolve, enabled, delay_min, repeat_min, days, from_hour, to_hour, skip_acked)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) RETURNING id`,
		c.Name, c.Kind, c.Target, c.Secret, c.MinSeverity, c.OnResolve, c.Enabled, c.DelayMin, c.RepeatMin, c.Days, c.FromHour, c.ToHour, c.SkipAcked).Scan(&id)
	if isUnique(err) {
		return 0, ErrConflict
	}
	return id, err
}

// UpdateChannel changes the name and options of a channel; target and
// secret change only when not empty.
func (s *Store) UpdateChannel(ctx context.Context, c Channel) error {
	var err error
	if c.Name, err = cleanName(c.Name); err != nil {
		return err
	}
	if err := c.cleanDuty(); err != nil {
		return err
	}
	if SeverityRank(c.MinSeverity) < 0 {
		return errors.New("unknown severity")
	}
	tag, err := s.db.Exec(ctx, `UPDATE notify_channels SET name=$2, min_severity=$3, on_resolve=$4, enabled=$5,
		target=CASE WHEN $6='' THEN target ELSE $6 END, secret=CASE WHEN $7='' THEN secret ELSE $7 END,
		delay_min=$8, repeat_min=$9, days=$10, from_hour=$11, to_hour=$12, skip_acked=$13 WHERE id=$1`,
		c.ID, c.Name, c.MinSeverity, c.OnResolve, c.Enabled, c.Target, c.Secret, c.DelayMin, c.RepeatMin, c.Days, c.FromHour, c.ToHour, c.SkipAcked)
	if isUnique(err) {
		return ErrConflict
	}
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// DeleteChannel removes a channel.
func (s *Store) DeleteChannel(ctx context.Context, id int64) error {
	tag, err := s.db.Exec(ctx, `DELETE FROM notify_channels WHERE id=$1`, id)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// ChannelResult records the outcome of a delivery.
func (s *Store) ChannelResult(ctx context.Context, id int64, at time.Time, sendErr error) error {
	msg := ""
	if sendErr != nil {
		msg = truncate(sendErr.Error(), 300)
	}
	_, err := s.db.Exec(ctx, `UPDATE notify_channels SET last_sent=CASE WHEN $3='' THEN $2 ELSE last_sent END, last_error=$3 WHERE id=$1`, id, at, msg)
	return err
}

// cleanDuty checks the escalation and on-call settings of a channel.
func (c *Channel) cleanDuty() error {
	if c.Days == 0 && c.FromHour == 0 && c.ToHour == 0 {
		c.Days, c.ToHour = 127, 24
	}
	switch {
	case c.DelayMin < 0 || c.DelayMin > 1440:
		return errors.New("wait 0–1440 minutes before telling the channel")
	case c.RepeatMin != 0 && (c.RepeatMin < 5 || c.RepeatMin > 1440):
		return errors.New("repeat every 5–1440 minutes, or not at all")
	case c.Days < 1 || c.Days > 127:
		return errors.New("choose at least one day")
	case c.FromHour < 0 || c.FromHour > 23 || c.ToHour < 1 || c.ToHour > 24 || c.FromHour == c.ToHour:
		return errors.New("the hours of duty are wrong")
	}
	return nil
}

// Next is the start of the window that is on at t or comes next (zero when
// none is left).
func (m *Maintenance) Next(t time.Time) time.Time {
	from, _, _ := m.Window(t)
	return from
}

// LastDay is the end of a repetition (zero without one).
func (m *Maintenance) LastDay() time.Time {
	if m.RepeatUntil == nil {
		return time.Time{}
	}
	return *m.RepeatUntil
}

// triggerCheck sets the device of a trigger that watches one check and
// makes sure the check has the value it watches.
func (s *Store) triggerCheck(ctx context.Context, in *TriggerInput) error {
	if in.CheckID == 0 || in.Kind == TriggerDeviceDown || in.Kind == TriggerHADegraded || in.Kind == TriggerLog {
		return nil
	}
	c, err := s.CheckByID(ctx, in.CheckID)
	if err != nil {
		return errors.New("the check does not exist")
	}
	in.DeviceID, in.CheckTypes = c.DeviceID, []string{c.Type}
	if in.Kind == TriggerMetric || in.Kind == TriggerForecast || in.Kind == TriggerAnomaly {
		if !HasMetric(c.Type, in.Metric, c.Params) {
			return errors.New("the check has no such value")
		}
	}
	return nil
}

// TriggersOfCheck names the triggers that watch only this check (they go
// with it).
func (s *Store) TriggersOfCheck(ctx context.Context, checkID int64) ([]string, error) {
	rows, err := s.db.Query(ctx, `SELECT name FROM triggers WHERE check_id=$1 ORDER BY name`, checkID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}
