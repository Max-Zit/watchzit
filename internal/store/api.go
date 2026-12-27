package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/max-zit/watchzit/internal/auth"
)

// ---- REST API tokens

// APIToken is a token for the REST API; it acts as its user, with the lower
// of its own role and the user's current role.
type APIToken struct {
	ID        int64
	UserID    int64
	Name      string
	Role      string
	Ops       bool   // may start network actions
	Kind      string // TokenRead or TokenAction of a FullZit connection; "" = made by hand
	ConnID    int64  // its connection
	CreatedAt time.Time
	ExpiresAt *time.Time
	LastUsed  *time.Time
	LastIP    string
}

// APITokenPrefix starts every API token (easy to recognise in secret scans).
const APITokenPrefix = "wzat_"

// ErrBadToken is returned for unknown tokens and tokens of disabled users.
var ErrBadToken = errors.New("invalid API token")

// ErrTokenExpired is returned for a known token past its end date.
var ErrTokenExpired = errors.New("expired API token")

// MaxDirectoryTokenDays: tokens of directory and single sign-on accounts
// end after at most this many days, because the directory is not asked at
// every API request (a user removed there keeps no token for long).
const MaxDirectoryTokenDays = 90

// roleRank orders the roles; unknown ones rank lowest.
func roleRank(r string) int {
	switch r {
	case RoleAdmin:
		return 2
	case RoleOperator:
		return 1
	}
	return 0
}

// RoleAtMost reports whether role r is a known role not above limit.
func RoleAtMost(r, limit string) bool { return ValidRole(r) && roleRank(r) <= roleRank(limit) }

// EffectiveRole is the lower of two roles (a token's and its user's); an
// unknown role gives a viewer.
func EffectiveRole(a, b string) string {
	if !ValidRole(a) || !ValidRole(b) {
		return RoleViewer
	}
	if roleRank(a) < roleRank(b) {
		return a
	}
	return b
}

// CheckAPIToken checks a new token's name, role and validity for a user
// without creating it (role "" = viewer).
func (s *Store) CheckAPIToken(ctx context.Context, userID int64, name, role string, validDays int) error {
	_, _, err := s.checkAPIToken(ctx, userID, name, role, validDays)
	return err
}

func (s *Store) checkAPIToken(ctx context.Context, userID int64, name, role string, validDays int) (string, string, error) {
	var err error
	if name, err = cleanName(name); err != nil {
		return "", "", err
	}
	if role == "" {
		role = RoleViewer
	}
	if !ValidRole(role) {
		return "", "", errors.New("unknown role")
	}
	var userRole, source string
	var n int
	if err := s.db.QueryRow(ctx, `SELECT role, source, (SELECT count(*) FROM api_tokens WHERE user_id=$1 AND kind='') FROM users WHERE id=$1`, userID).
		Scan(&userRole, &source, &n); err != nil {
		return "", "", notFound(err)
	}
	if !RoleAtMost(role, userRole) {
		return "", "", errors.New("a token cannot have a higher role than its user")
	}
	if validDays < 0 || validDays > 3650 {
		return "", "", errors.New("a token can be valid for up to 3650 days (0 = no limit)")
	}
	if source != SourceLocal && (validDays == 0 || validDays > MaxDirectoryTokenDays) {
		return "", "", errors.New("tokens of directory and single sign-on accounts are valid for at most 90 days")
	}
	if n >= 20 {
		return "", "", errors.New("at most 20 API tokens per user")
	}
	return name, role, nil
}

// CreateAPIToken makes a token for a user; the plain token is returned once.
// role "" makes a viewer token; it may not be above the user's role.
func (s *Store) CreateAPIToken(ctx context.Context, userID int64, name, role string, validDays int) (int64, string, error) {
	return s.createAPIToken(ctx, "", userID, name, role, false, validDays)
}

// CreateOpsToken makes a token that may also start network actions.
func (s *Store) CreateOpsToken(ctx context.Context, userID int64, name, role string, validDays int) (int64, string, error) {
	if !CanOps(role) {
		return 0, "", ErrOpsRole
	}
	return s.createAPIToken(ctx, "", userID, name, role, true, validDays)
}

// CreateSessionToken makes a token for the user of a session. ErrNotFound:
// the session ended while the user confirmed (a reset, a new password).
func (s *Store) CreateSessionToken(ctx context.Context, session string, userID int64, name, role string, ops bool, validDays int) (int64, string, error) {
	if session == "" {
		return 0, "", ErrNotFound
	}
	if ops && !CanOps(role) {
		return 0, "", ErrOpsRole
	}
	return s.createAPIToken(ctx, session, userID, name, role, ops, validDays)
}

// ErrOpsRole: only these roles may get network actions.
var ErrOpsRole = errors.New("network actions need a token with the operator or administrator role")

// CanOps tells whether a token of this role may get network actions.
func CanOps(role string) bool { return ValidRole(role) && RoleAtMost(RoleOperator, role) }

func (s *Store) createAPIToken(ctx context.Context, session string, userID int64, name, role string, ops bool, validDays int) (int64, string, error) {
	name, role, err := s.checkAPIToken(ctx, userID, name, role, validDays)
	if err != nil {
		return 0, "", err
	}
	tok := APITokenPrefix + auth.RandomToken(30)
	var exp *time.Time
	if validDays > 0 {
		t := s.now().AddDate(0, 0, validDays)
		exp = &t
	}
	var id int64
	err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if session != "" {
			if _, err := lockSession(ctx, tx, userID, session, StageFull); err != nil {
				return err
			}
		}
		return tx.QueryRow(ctx, `INSERT INTO api_tokens(user_id, name, role, token_hash, expires_at, created_at, ops) VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id`,
			userID, name, role, auth.HashToken("api", tok), exp, s.now(), ops).Scan(&id)
	})
	return id, tok, err
}

// APITokens lists a user's tokens.
func (s *Store) APITokens(ctx context.Context, userID int64) ([]APIToken, error) {
	rows, err := s.db.Query(ctx, `SELECT id, user_id, name, role, ops, created_at, expires_at, last_used, last_ip, kind FROM api_tokens WHERE user_id=$1 ORDER BY created_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []APIToken
	for rows.Next() {
		var t APIToken
		if err := rows.Scan(&t.ID, &t.UserID, &t.Name, &t.Role, &t.Ops, &t.CreatedAt, &t.ExpiresAt, &t.LastUsed, &t.LastIP, &t.Kind); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// DeleteAPIToken revokes a token of a user; the two tokens of a FullZit
// connection only together.
func (s *Store) DeleteAPIToken(ctx context.Context, userID, id int64) (string, error) {
	var name string
	err := s.db.QueryRow(ctx, `WITH t AS (SELECT id, name, connection_id FROM api_tokens WHERE id=$1 AND user_id=$2),
		d AS (DELETE FROM api_tokens a USING t WHERE a.id=t.id OR a.connection_id=t.connection_id) SELECT name FROM t`, id, userID).Scan(&name)
	return name, notFound(err)
}

// UserByAPIToken finds the enabled user of a valid token and notes its use.
// It returns ErrTokenExpired for a known token past its end and ErrBadToken
// for anything else that is not valid.
func (s *Store) UserByAPIToken(ctx context.Context, token, ip string) (*User, *APIToken, error) {
	if !strings.HasPrefix(token, APITokenPrefix) || len(token) > 200 {
		return nil, nil, ErrBadToken
	}
	var t APIToken
	err := s.db.QueryRow(ctx, `SELECT id, user_id, name, role, ops, created_at, expires_at, kind, COALESCE(connection_id, 0) FROM api_tokens WHERE token_hash=$1`, auth.HashToken("api", token)).
		Scan(&t.ID, &t.UserID, &t.Name, &t.Role, &t.Ops, &t.CreatedAt, &t.ExpiresAt, &t.Kind, &t.ConnID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, ErrBadToken
	}
	if err != nil {
		return nil, nil, err
	}
	u, err := s.UserByID(ctx, t.UserID)
	if err != nil || u.Disabled || t.Kind != "" && !u.IsAdmin() {
		return nil, nil, ErrBadToken
	}
	if t.ExpiresAt != nil && s.now().After(*t.ExpiresAt) {
		return nil, nil, ErrTokenExpired
	}
	_, _ = s.db.Exec(ctx, `UPDATE api_tokens SET last_used=$2, last_ip=$3 WHERE id=$1`, t.ID, s.now(), truncate(ip, 64))
	return u, &t, nil
}

// ---- Idempotency-Key of API requests

// IdempotencyTTL is how long the answer to a keyed request is kept.
const IdempotencyTTL = 24 * time.Hour

// idempotencyStale: a first request that has not finished after this long
// is taken as lost (the server stopped), so a retry may run it again.
const idempotencyStale = 2 * time.Minute

// Errors of BeginIdempotent.
var (
	ErrIdempotencyMismatch = errors.New("this Idempotency-Key was used for another request")
	ErrIdempotencyBusy     = errors.New("a request with this Idempotency-Key is still running")
)

// IdempotentAnswer is the stored answer of a keyed request.
type IdempotentAnswer struct {
	Status      int
	Body        []byte
	ContentType string // the headers of the first answer ("" when not set)
	Location    string
}

// BeginIdempotent claims a key of a token for a request (hash identifies
// the request). It returns the stored answer when the same request was
// answered before (nil: the caller runs it and then calls FinishIdempotent
// or AbortIdempotent), ErrIdempotencyMismatch when the key belongs to
// another request and ErrIdempotencyBusy while the first one still runs.
func (s *Store) BeginIdempotent(ctx context.Context, tokenID int64, key, hash string) (*IdempotentAnswer, error) {
	for range 3 {
		now := s.now()
		if _, err := s.db.Exec(ctx, `DELETE FROM api_idempotency WHERE token_id=$1 AND key=$2 AND created_at < $3`, tokenID, key, now.Add(-IdempotencyTTL)); err != nil {
			return nil, err
		}
		tag, err := s.db.Exec(ctx, `INSERT INTO api_idempotency(token_id, key, request_hash, created_at) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING`, tokenID, key, hash, now)
		if err != nil {
			return nil, err
		}
		if tag.RowsAffected() == 1 {
			return nil, nil
		}
		var stored string
		var a IdempotentAnswer
		err = s.db.QueryRow(ctx, `SELECT request_hash, status, body, content_type, location FROM api_idempotency WHERE token_id=$1 AND key=$2`, tokenID, key).
			Scan(&stored, &a.Status, &a.Body, &a.ContentType, &a.Location)
		if errors.Is(err, pgx.ErrNoRows) {
			continue // removed meanwhile
		}
		if err != nil {
			return nil, err
		}
		if stored != hash {
			return nil, ErrIdempotencyMismatch
		}
		if a.Status != 0 {
			return &a, nil
		}
		// still running: take over a first request that was lost long ago
		tag, err = s.db.Exec(ctx, `UPDATE api_idempotency SET created_at=$3 WHERE token_id=$1 AND key=$2 AND status=0 AND created_at < $4`,
			tokenID, key, now, now.Add(-idempotencyStale))
		if err != nil {
			return nil, err
		}
		if tag.RowsAffected() == 1 {
			return nil, nil
		}
		return nil, ErrIdempotencyBusy
	}
	return nil, ErrIdempotencyBusy
}

// FinishIdempotent stores the answer of a keyed request.
func (s *Store) FinishIdempotent(ctx context.Context, tokenID int64, key string, a IdempotentAnswer) error {
	if a.Body == nil {
		a.Body = []byte{}
	}
	_, err := s.db.Exec(ctx, `UPDATE api_idempotency SET status=$3, body=$4, content_type=$5, location=$6 WHERE token_id=$1 AND key=$2`,
		tokenID, key, a.Status, a.Body, a.ContentType, a.Location)
	return err
}

// AbortIdempotent forgets a key whose request failed on the server's side,
// so a retry runs it again.
func (s *Store) AbortIdempotent(ctx context.Context, tokenID int64, key string) error {
	_, err := s.db.Exec(ctx, `DELETE FROM api_idempotency WHERE token_id=$1 AND key=$2`, tokenID, key)
	return err
}

// PurgeIdempotency deletes answers older than IdempotencyTTL.
func (s *Store) PurgeIdempotency(ctx context.Context) error {
	_, err := s.db.Exec(ctx, `DELETE FROM api_idempotency WHERE created_at < $1`, s.now().Add(-IdempotencyTTL))
	return err
}

// ---- maintenance over the API

// ErrMaintenanceNotRunning: only a running one-time window can be ended
// over the API.
var ErrMaintenanceNotRunning = errors.New("only a running one-time maintenance window can be ended; change a planned or repeating one in the console")

// EndMaintenanceNow ends a running one-time window now. A window that has
// already ended stays as it is (ended reports whether this call ended it),
// so the call can be repeated and gives the same answer.
func (s *Store) EndMaintenanceNow(ctx context.Context, id int64) (m *Maintenance, ended bool, err error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, false, err
	}
	defer tx.Rollback(ctx)
	m = &Maintenance{}
	err = tx.QueryRow(ctx, `SELECT id, name, starts_at, ends_at, device_ids, group_ids, created_by, created_at, repeat FROM maintenance WHERE id=$1 FOR UPDATE`, id).
		Scan(&m.ID, &m.Name, &m.StartsAt, &m.EndsAt, &m.DeviceIDs, &m.GroupIDs, &m.CreatedBy, &m.CreatedAt, &m.Repeat)
	if err != nil {
		return nil, false, notFound(err)
	}
	now := s.now()
	if m.Repeat != "" || m.StartsAt.After(now) {
		return m, false, ErrMaintenanceNotRunning
	}
	if m.EndsAt.After(now) {
		if err := tx.QueryRow(ctx, `UPDATE maintenance SET ends_at=GREATEST(starts_at + interval '1 second', $2) WHERE id=$1 RETURNING ends_at`, id, now).Scan(&m.EndsAt); err != nil {
			return nil, false, err
		}
		ended = true
	}
	return m, ended, tx.Commit(ctx)
}

// ---- dashboards

// Widget kinds.
const (
	WidgetGraph    = "graph"    // a check's graph
	WidgetValue    = "value"    // the latest value of a check's metric, big
	WidgetStatus   = "status"   // devices of a group (or all) with their state
	WidgetProblems = "problems" // open problems
	WidgetMap      = "map"      // a link to a map with its worst state
	WidgetQuery    = "query"    // a graph of a data source query
)

// WidgetKinds lists the widget kinds.
var WidgetKinds = []string{WidgetGraph, WidgetValue, WidgetStatus, WidgetProblems, WidgetMap, WidgetQuery}

// Widget is one tile of a dashboard.
type Widget struct {
	Kind    string      `json:"kind"`
	Title   string      `json:"title,omitempty"`
	Size    string      `json:"size,omitempty"` // s, m, l (columns of the grid)
	CheckID int64       `json:"check,omitempty"`
	Metric  string      `json:"metric,omitempty"`
	GroupID int64       `json:"group,omitempty"`
	MapID   int64       `json:"map,omitempty"`
	Query   *GraphQuery `json:"query,omitempty"` // of a query widget
}

// Dashboard is a page of widgets.
type Dashboard struct {
	ID        int64
	Name      string
	Widgets   []Widget
	CreatedBy string
	CreatedAt time.Time
}

func (w *Widget) clean() error {
	if !slices.Contains(WidgetKinds, w.Kind) {
		return errors.New("unknown widget")
	}
	w.Title = strings.TrimSpace(w.Title)
	if len(w.Title) > 100 {
		return errors.New("the title is too long")
	}
	if w.Size != "s" && w.Size != "l" {
		w.Size = "m"
	}
	if w.Kind != WidgetQuery {
		w.Query = nil
	}
	switch w.Kind {
	case WidgetGraph, WidgetValue:
		if w.CheckID <= 0 {
			return errors.New("choose a check")
		}
		w.GroupID, w.MapID = 0, 0
		if w.Kind == WidgetGraph {
			w.Metric = ""
		}
	case WidgetStatus:
		w.CheckID, w.Metric, w.MapID = 0, "", 0
	case WidgetProblems:
		w.CheckID, w.Metric, w.MapID = 0, "", 0
	case WidgetMap:
		if w.MapID <= 0 {
			return errors.New("choose a map")
		}
		w.CheckID, w.Metric, w.GroupID = 0, "", 0
	case WidgetQuery:
		if w.Query == nil {
			return errors.New("choose a data source")
		}
		if err := cleanQueries([]GraphQuery{*w.Query}, map[int64]bool{w.Query.Source: w.Query.Source > 0}); err != nil {
			return err
		}
		w.CheckID, w.Metric, w.GroupID, w.MapID = 0, "", 0, 0
	}
	return nil
}

func scanDashboard(row pgx.Row) (*Dashboard, error) {
	d := &Dashboard{}
	var raw []byte
	err := row.Scan(&d.ID, &d.Name, &raw, &d.CreatedBy, &d.CreatedAt)
	if err == nil {
		err = json.Unmarshal(raw, &d.Widgets)
	}
	return d, err
}

// Dashboards lists the dashboards.
func (s *Store) Dashboards(ctx context.Context) ([]*Dashboard, error) {
	rows, err := s.db.Query(ctx, `SELECT id, name, widgets, created_by, created_at FROM dashboards ORDER BY lower(name)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Dashboard
	for rows.Next() {
		d, err := scanDashboard(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// DashboardByID loads a dashboard.
func (s *Store) DashboardByID(ctx context.Context, id int64) (*Dashboard, error) {
	d, err := scanDashboard(s.db.QueryRow(ctx, `SELECT id, name, widgets, created_by, created_at FROM dashboards WHERE id=$1`, id))
	return d, notFound(err)
}

// CreateDashboard adds an empty dashboard.
func (s *Store) CreateDashboard(ctx context.Context, name, by string) (int64, error) {
	var err error
	if name, err = cleanName(name); err != nil {
		return 0, err
	}
	var id int64
	err = s.db.QueryRow(ctx, `INSERT INTO dashboards(name, created_by, created_at) VALUES($1,$2,$3) RETURNING id`, name, by, s.now()).Scan(&id)
	if isUnique(err) {
		return 0, ErrConflict
	}
	return id, err
}

// RenameDashboard changes a dashboard's name.
func (s *Store) RenameDashboard(ctx context.Context, id int64, name string) error {
	var err error
	if name, err = cleanName(name); err != nil {
		return err
	}
	tag, err := s.db.Exec(ctx, `UPDATE dashboards SET name=$2 WHERE id=$1`, id, name)
	if isUnique(err) {
		return ErrConflict
	}
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// SetWidgets stores the widgets of a dashboard.
func (s *Store) SetWidgets(ctx context.Context, id int64, ws []Widget) error {
	if len(ws) > 60 {
		return errors.New("at most 60 widgets on a dashboard")
	}
	for i := range ws {
		if err := ws[i].clean(); err != nil {
			return err
		}
	}
	if ws == nil {
		ws = []Widget{}
	}
	raw, _ := json.Marshal(ws)
	tag, err := s.db.Exec(ctx, `UPDATE dashboards SET widgets=$2 WHERE id=$1`, id, raw)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// DeleteDashboard removes a dashboard.
func (s *Store) DeleteDashboard(ctx context.Context, id int64) error {
	tag, err := s.db.Exec(ctx, `DELETE FROM dashboards WHERE id=$1`, id)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// CheckValues returns the latest value of each metric of a check.
func (s *Store) CheckValues(ctx context.Context, id int64) (map[string]float64, error) {
	var raw []byte
	if err := s.db.QueryRow(ctx, `SELECT last_values FROM checks WHERE id=$1`, id).Scan(&raw); err != nil {
		return nil, notFound(err)
	}
	out := map[string]float64{}
	_ = json.Unmarshal(raw, &out)
	return out, nil
}
