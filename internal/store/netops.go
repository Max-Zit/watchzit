package store

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Network actions from the API (internal/netops does them).

// DeviceOps is whether network actions may run on a device, and the login
// they use (separate from the read-only one of the backups).
type DeviceOps struct {
	DeviceID  int64
	Allowed   bool
	User      string
	Secret    string // sealed in the database, open here
	HasSecret bool
}

func opsPurpose(dev int64) string { return "device_ops.secret." + strconv.FormatInt(dev, 10) }

// DeviceOpsOf returns the settings of a device (all off when there are none).
func (s *Store) DeviceOpsOf(ctx context.Context, dev int64) (*DeviceOps, error) {
	o := &DeviceOps{DeviceID: dev}
	var secret string
	err := s.db.QueryRow(ctx, `SELECT allowed, username, secret FROM device_ops_access WHERE device_id=$1`, dev).Scan(&o.Allowed, &o.User, &secret)
	if errors.Is(err, pgx.ErrNoRows) {
		return o, nil
	}
	if err != nil {
		return nil, err
	}
	o.HasSecret = secret != ""
	o.Secret, err = s.box.open(opsPurpose(dev), secret)
	return o, err
}

// SaveDeviceOps stores the settings; an empty secret keeps the saved one,
// clear removes the login.
func (s *Store) SaveDeviceOps(ctx context.Context, o DeviceOps, clear bool) error {
	o.User = strings.TrimSpace(o.User)
	if clear {
		o.User, o.Secret = "", ""
	}
	if len(o.User) > 100 || len(o.Secret) > 500 {
		return errors.New("the password or key is too long")
	}
	if o.Secret != "" && o.User == "" {
		return errors.New("enter the SSH user")
	}
	_, err := s.db.Exec(ctx, `INSERT INTO device_ops_access(device_id, allowed, username, secret) VALUES($1,$2,$3,$4)
		ON CONFLICT (device_id) DO UPDATE SET allowed=$2, username=$3, secret = CASE WHEN $5 OR $3 = '' THEN '' WHEN $4 = '' THEN device_ops_access.secret ELSE $4 END`,
		o.DeviceID, o.Allowed, o.User, s.box.seal(opsPurpose(o.DeviceID), o.Secret), clear)
	return err
}

// opsOff switches the network actions of a device off: its SSH host key is
// no longer known. (UpdateDevice does the same for another address.)
const opsOff = `UPDATE device_ops_access SET allowed=false WHERE device_id=$1`

// States of a network action.
const (
	OpQueued      = "queued"
	OpRunning     = "running"
	OpDone        = "done"
	OpFailed      = "failed"
	OpReverted    = "reverted"
	OpInterrupted = "interrupted"
)

// NetOpParams are the parameters of an action.
type NetOpParams struct {
	Port    string `json:"port,omitempty"`
	Version string `json:"version,omitempty"`
}

// NetOpLine is a line of an action's log.
type NetOpLine struct {
	At   time.Time `json:"at"`
	Text string    `json:"text"`
}

// NetOp is a network action.
type NetOp struct {
	ID        int64
	DeviceID  int64 // 0 = the device was deleted
	Device    string
	Op        string
	Params    NetOpParams
	Status    string
	Result    string
	Log       []NetOpLine
	Safety    string // what may still be on the device
	OwnLogin  bool   // the request brought its login
	User      string
	TokenID   int64
	Token     string
	IP        string
	Key       string // the Idempotency-Key
	HostKey   string // of the device, only for CreateNetOp: one action per machine
	CreatedAt time.Time
	StartedAt *time.Time
	EndedAt   *time.Time
}

// Errors of CreateNetOp.
var (
	ErrOpBusy  = errors.New("another action is running on this device")
	ErrOpLimit = errors.New("too many actions in the last hour")
)

const netOpCols = `id, COALESCE(device_id,0), device, op, params, status, result, log, safety, own_login, username, token_id, token_name, ip, idem_key, created_at, started_at, finished_at`

func scanNetOp(row interface{ Scan(...any) error }) (*NetOp, error) {
	o := &NetOp{}
	var params, log []byte
	if err := row.Scan(&o.ID, &o.DeviceID, &o.Device, &o.Op, &params, &o.Status, &o.Result, &log, &o.Safety, &o.OwnLogin, &o.User, &o.TokenID, &o.Token, &o.IP, &o.Key,
		&o.CreatedAt, &o.StartedAt, &o.EndedAt); err != nil {
		return nil, notFound(err)
	}
	if err := json.Unmarshal(params, &o.Params); err != nil {
		return nil, err
	}
	return o, json.Unmarshal(log, &o.Log)
}

// netOpsLock serializes new actions, so the limit per hour holds.
const netOpsLock = 7263003

// CreateNetOp queues an action: ErrOpBusy while another one runs on the
// device (or on another entry of the same machine), ErrOpLimit after perHour actions of the console in an hour. An
// action the same token already started with the same key is returned with
// again set (a retry after the server stopped does not start a second one).
func (s *Store) CreateNetOp(ctx context.Context, o NetOp, perHour int) (op *NetOp, again bool, err error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, false, err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, netOpsLock); err != nil {
		return nil, false, err
	}
	now := s.now()
	op, err = scanNetOp(tx.QueryRow(ctx, `SELECT `+netOpCols+` FROM net_ops WHERE token_id=$1 AND idem_key=$2 AND created_at > $3 ORDER BY id DESC LIMIT 1`,
		o.TokenID, o.Key, now.Add(-IdempotencyTTL)))
	if err == nil {
		return op, true, nil
	}
	if !errors.Is(err, ErrNotFound) {
		return nil, false, err
	}
	var n int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM net_ops WHERE created_at > $1`, now.Add(-time.Hour)).Scan(&n); err != nil {
		return nil, false, err
	}
	if n >= perHour {
		return nil, false, ErrOpLimit
	}
	params, _ := json.Marshal(o.Params)
	machine := ""
	if o.HostKey != "" {
		machine = s.KeyedHash([]byte("machine\n"), []byte(o.HostKey))
	}
	op, err = scanNetOp(tx.QueryRow(ctx, `INSERT INTO net_ops(device_id, device, op, params, own_login, username, token_id, token_name, ip, idem_key, created_at, machine)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING `+netOpCols,
		o.DeviceID, o.Device, o.Op, params, o.OwnLogin, o.User, o.TokenID, o.Token, truncate(o.IP, 64), o.Key, now, machine))
	if isUnique(err) {
		return nil, false, ErrOpBusy
	}
	if err != nil {
		return nil, false, err
	}
	return op, false, tx.Commit(ctx)
}

// NetOpsRunning counts the actions that have not ended.
func (s *Store) NetOpsRunning(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRow(ctx, `SELECT count(*) FROM net_ops WHERE status IN ('queued','running')`).Scan(&n)
	return n, err
}

// OpsTokenValid tells whether a token may still start network actions: it
// was not revoked and has not expired, has the permission, and its user is
// enabled and an operator or administrator.
func (s *Store) OpsTokenValid(ctx context.Context, tokenID int64) (bool, error) {
	var ops, disabled bool
	var role, userRole string
	var ends *time.Time
	err := s.db.QueryRow(ctx, `SELECT t.ops AND (t.kind='' OR u.role='admin'), t.role, t.expires_at, u.role, u.disabled FROM api_tokens t JOIN users u ON u.id=t.user_id WHERE t.id=$1`, tokenID).
		Scan(&ops, &role, &ends, &userRole, &disabled)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return ops && !disabled && CanOps(EffectiveRole(role, userRole)) && (ends == nil || !s.now().After(*ends)), nil
}

// StartNetOp marks a queued action as running; ErrNotFound: it is not
// queued any more.
func (s *Store) StartNetOp(ctx context.Context, id int64) error {
	tag, err := s.db.Exec(ctx, `UPDATE net_ops SET status='running', started_at=$2 WHERE id=$1 AND status='queued'`, id, s.now())
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// SetNetOpLog stores the log of a running action.
func (s *Store) SetNetOpLog(ctx context.Context, id int64, log []NetOpLine) error {
	raw, _ := json.Marshal(log)
	_, err := s.db.Exec(ctx, `UPDATE net_ops SET log=$2 WHERE id=$1 AND status='running'`, id, raw)
	return err
}

// SetNetOpSafety stores what may be on the device from now on ("" =
// nothing). It fails when the action is not running any more.
func (s *Store) SetNetOpSafety(ctx context.Context, id int64, text string) error {
	tag, err := s.db.Exec(ctx, `UPDATE net_ops SET safety=$2 WHERE id=$1 AND status='running'`, id, text)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// FinishNetOp ends an action that has not ended yet.
func (s *Store) FinishNetOp(ctx context.Context, id int64, status, result string) (*NetOp, error) {
	return scanNetOp(s.db.QueryRow(ctx, `UPDATE net_ops SET status=$2, result=$3, finished_at=$4 WHERE id=$1 AND status IN ('queued','running') RETURNING `+netOpCols,
		id, status, result, s.now()))
}

// UnfinishedNetOps lists the actions a stopped server left behind.
func (s *Store) UnfinishedNetOps(ctx context.Context) ([]*NetOp, error) {
	return s.netOps(ctx, `WHERE status IN ('queued','running') ORDER BY id`)
}

// NetOps lists the newest actions of a device.
func (s *Store) NetOps(ctx context.Context, dev int64, limit int) ([]*NetOp, error) {
	return s.netOps(ctx, `WHERE device_id=$1 ORDER BY id DESC LIMIT $2`, dev, limit)
}

func (s *Store) netOps(ctx context.Context, where string, args ...any) ([]*NetOp, error) {
	rows, err := s.db.Query(ctx, `SELECT `+netOpCols+` FROM net_ops `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*NetOp
	for rows.Next() {
		o, err := scanNetOp(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// NetOpByID loads an action.
func (s *Store) NetOpByID(ctx context.Context, id int64) (*NetOp, error) {
	return scanNetOp(s.db.QueryRow(ctx, `SELECT `+netOpCols+` FROM net_ops WHERE id=$1`, id))
}

// PurgeNetOps deletes actions that ended a year ago (the audit log keeps
// them).
func (s *Store) PurgeNetOps(ctx context.Context) error {
	_, err := s.db.Exec(ctx, `DELETE FROM net_ops WHERE created_at < $1 AND status NOT IN ('queued','running')`, s.now().AddDate(-1, 0, 0))
	return err
}

// ---- what is plugged into the ports of a device

// PortLink is a link drawn on a map between this device and something else.
type PortLink struct {
	IfIndex int    // this device's port (0 = not given)
	Other   int64  // the other device (0 = a cloud, a picture …)
	Name    string // its name
}

// MapPortLinks lists the links of a device on all maps.
func (s *Store) MapPortLinks(ctx context.Context, dev int64) ([]PortLink, error) {
	rows, err := s.db.Query(ctx, `SELECT DISTINCT x.ifx, COALESCE(x.other,0), COALESCE(d.name,'') FROM (
			SELECT COALESCE(l.a_if,0) AS ifx, nb.device_id AS other FROM map_links l JOIN map_nodes na ON na.id=l.a_node JOIN map_nodes nb ON nb.id=l.b_node WHERE na.device_id=$1
			UNION ALL
			SELECT COALESCE(l.b_if,0), na.device_id FROM map_links l JOIN map_nodes na ON na.id=l.a_node JOIN map_nodes nb ON nb.id=l.b_node WHERE nb.device_id=$1
		) x LEFT JOIN devices d ON d.id=x.other ORDER BY 1, 2`, dev)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (PortLink, error) {
		var l PortLink
		err := r.Scan(&l.IfIndex, &l.Other, &l.Name)
		return l, err
	})
}
