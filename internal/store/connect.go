package store

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/max-zit/watchzit/internal/auth"
)

// FullZit connections (CONNECT v1).

// Kinds of API tokens: made by hand, or one of the two of a connection.
const (
	TokenRead   = "read"   // reads like a viewer
	TokenAction = "action" // may do exactly the calls the web package lists
)

// connectCodeLife is how long a code between Allow and the exchange works.
const connectCodeLife = 2 * time.Minute

// connectDays is how long the tokens of a connection are valid.
const connectDays = 365

// connectLock serializes everything that changes connections or their codes,
// and what takes them from an account (a new password, a demotion …). It
// comes before every row lock.
const connectLock = 7315520641

// ErrConnectCode is the one answer to every wrong exchange.
var ErrConnectCode = errors.New("the code is not valid")

func hashConnectCode(code string) string { return auth.HashToken("connect-code", code) }

func lockConnections(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, int64(connectLock))
	return err
}

// ConnectDays is how many days a connection lasts that an account of this
// source allows: a directory is not asked at every request, so its
// accounts give less.
func ConnectDays(source string) int {
	if source != SourceLocal {
		return MaxDirectoryTokenDays
	}
	return connectDays
}

// ConnectRequest is what an administrator allowed.
type ConnectRequest struct {
	Approver    int64
	Session     string // the hash of the approver's session
	RedirectURI string
	Origin      string // https://host[:port]
	Host        string
	Challenge   string // of the code verifier (S256)
	Actions     bool   // an action token too
	Ops         bool   // which may also start network actions
}

// NewConnectCode stores an allowed request and returns its one-time code
// (ErrNotFound: the approver may not allow it any more).
// Nothing else changes before the exchange.
func (s *Store) NewConnectCode(ctx context.Context, q ConnectRequest) (string, error) {
	if q.Origin == "" || q.Host == "" || q.RedirectURI == "" || q.Challenge == "" || q.Ops && !q.Actions {
		return "", errors.New("incomplete connect request")
	}
	code, now := auth.RandomToken(32), s.now()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lockConnections(ctx, tx); err != nil {
		return "", err
	}
	// confirming takes a moment: the account may have been reset, demoted or
	// signed out meanwhile
	var ok bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users u JOIN sessions s ON s.user_id=u.id WHERE u.id=$1 AND u.role='admin' AND NOT u.disabled AND s.token_hash=$2)`, q.Approver, q.Session).Scan(&ok); err != nil {
		return "", err
	}
	if !ok {
		return "", ErrNotFound
	}
	if _, err := tx.Exec(ctx, `DELETE FROM connect_codes WHERE expires_at < $1`, now.Add(-time.Hour)); err != nil {
		return "", err
	}
	_, err = tx.Exec(ctx, `INSERT INTO connect_codes(code_hash, approver, redirect_uri, origin, host, challenge, actions, ops, created_at, expires_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, hashConnectCode(code), q.Approver, q.RedirectURI, q.Origin, q.Host, q.Challenge, q.Actions, q.Ops, now, now.Add(connectCodeLife))
	if err != nil {
		return "", err
	}
	return code, tx.Commit(ctx)
}

// Exchange is a finished exchange. The tokens are returned once.
type Exchange struct {
	Origin, Host string
	Approver     string // username
	ApproverID   int64
	ReadToken    string
	ActionToken  string // "" without actions
	Ops          bool
	ExpiresAt    time.Time
	New          bool // this address was not connected before
}

// ExchangeConnectCode turns a code into tokens. Everything wrong is
// ErrConnectCode. A code used again within its life also ends the
// connection it made, because somebody else has it too: ended names its host.
// With a right code whose approver is no administrator any more, x tells
// which request it was.
func (s *Store) ExchangeConnectCode(ctx context.Context, code, verifier, redirectURI string) (x *Exchange, ended string, err error) {
	h := hashConnectCode(code)
	// an unknown code takes no lock: anybody may send one
	var known bool
	if err := s.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM connect_codes WHERE code_hash=$1)`, h).Scan(&known); err != nil {
		return nil, "", err
	}
	if !known {
		return nil, "", ErrConnectCode
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lockConnections(ctx, tx); err != nil {
		return nil, "", err
	}
	var q ConnectRequest
	var expires time.Time
	var used *time.Time
	var made *int64
	err = tx.QueryRow(ctx, `SELECT approver, redirect_uri, origin, host, challenge, actions, ops, expires_at, used_at, connection_id FROM connect_codes WHERE code_hash=$1`, h).
		Scan(&q.Approver, &q.RedirectURI, &q.Origin, &q.Host, &q.Challenge, &q.Actions, &q.Ops, &expires, &used, &made)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, "", ErrConnectCode
	}
	if err != nil {
		return nil, "", err
	}
	now := s.now()
	if !now.Before(expires) {
		return nil, "", ErrConnectCode
	}
	if used != nil {
		if made == nil {
			return nil, "", ErrConnectCode
		}
		if err := endConnection(ctx, tx, *made, q.Origin); err != nil {
			return nil, "", err
		}
		if err := tx.Commit(ctx); err != nil {
			return nil, "", err
		}
		return nil, q.Host, ErrConnectCode
	}
	sum := sha256.Sum256([]byte(verifier))
	same := func(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }
	if !same(base64.RawURLEncoding.EncodeToString(sum[:]), q.Challenge) || !same(redirectURI, q.RedirectURI) {
		return nil, "", ErrConnectCode
	}
	// the row lock: a demotion or a disabled account comes before or after
	// this exchange, never in between
	x = &Exchange{Origin: q.Origin, Host: q.Host, ApproverID: q.Approver, Ops: q.Ops}
	var source string
	err = tx.QueryRow(ctx, `SELECT username, source FROM users WHERE id=$1 AND role='admin' AND NOT disabled FOR SHARE`, q.Approver).Scan(&x.Approver, &source)
	if errors.Is(err, pgx.ErrNoRows) {
		return x, "", ErrConnectCode
	}
	if err != nil {
		return nil, "", err
	}
	x.ExpiresAt = now.AddDate(0, 0, ConnectDays(source))
	var conn int64
	err = tx.QueryRow(ctx, `UPDATE connections SET host=$2, approved_by=$3, updated_at=$4 WHERE origin=$1 RETURNING id`, q.Origin, q.Host, x.Approver, now).Scan(&conn)
	if errors.Is(err, pgx.ErrNoRows) {
		x.New = true
		err = tx.QueryRow(ctx, `INSERT INTO connections(origin, host, approved_by, unseen_by, created_at, updated_at)
			VALUES($1,$2,$3,(SELECT COALESCE(array_agg(id), '{}') FROM users WHERE role='admin' AND NOT disabled AND id<>$4),$5,$5) RETURNING id`,
			q.Origin, q.Host, x.Approver, q.Approver, now).Scan(&conn)
	}
	if err != nil {
		return nil, "", err
	}
	if x.ReadToken, err = connectToken(ctx, tx, conn, TokenRead, RoleViewer, false, x, now); err != nil {
		return nil, "", err
	}
	if q.Actions {
		x.ActionToken, err = connectToken(ctx, tx, conn, TokenAction, RoleOperator, q.Ops, x, now)
	} else {
		_, err = tx.Exec(ctx, `DELETE FROM api_tokens WHERE connection_id=$1 AND kind=$2`, conn, TokenAction)
	}
	if err != nil {
		return nil, "", err
	}
	tag, err := tx.Exec(ctx, `UPDATE connect_codes SET used_at=$2, connection_id=$3 WHERE code_hash=$1`, h, now, conn)
	if err != nil {
		return nil, "", err
	}
	if tag.RowsAffected() == 0 {
		return nil, "", ErrConnectCode // the approver's account was reset at this moment
	}
	return x, "", tx.Commit(ctx)
}

// connectToken makes a token of a connection, or gives the one it has a new
// secret, approver, end and rights.
func connectToken(ctx context.Context, tx pgx.Tx, conn int64, kind, role string, ops bool, x *Exchange, now time.Time) (string, error) {
	tok := APITokenPrefix + auth.RandomToken(30)
	name := cutText("FullZit "+x.Host, 100)
	_, err := tx.Exec(ctx, `INSERT INTO api_tokens(user_id, name, role, token_hash, expires_at, created_at, ops, connection_id, kind) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)
		ON CONFLICT (connection_id, kind) DO UPDATE SET user_id=$1, name=$2, role=$3, token_hash=$4, expires_at=$5, created_at=$6, ops=$7, last_used=NULL, last_ip=''`,
		x.ApproverID, name, role, auth.HashToken("api", tok), x.ExpiresAt, now, ops, conn, kind)
	return tok, err
}

// Connection is a connected central console.
type Connection struct {
	ID         int64
	Origin     string
	Host       string
	ApprovedBy string
	CreatedAt  time.Time
	UpdatedAt  time.Time
	// ExpiresAt is the end of the read token (nil: the token is gone).
	ExpiresAt *time.Time
	Actions   bool // it has an action token
	Ops       bool // which may start network actions
	LastUsed  *time.Time
	LastIP    string
	Active    bool // the read token works now
}

func (s *Store) connections(ctx context.Context, where string, args ...any) ([]Connection, error) {
	rows, err := s.db.Query(ctx, `SELECT c.id, c.origin, c.host, c.approved_by, c.created_at, c.updated_at, r.expires_at,
		a.id IS NOT NULL, COALESCE(a.ops, false), COALESCE(u.role='admin' AND NOT u.disabled, false),
		r.last_used, COALESCE(r.last_ip, ''), a.last_used, COALESCE(a.last_ip, '')
		FROM connections c LEFT JOIN api_tokens r ON r.connection_id=c.id AND r.kind='read'
		LEFT JOIN users u ON u.id=r.user_id
		LEFT JOIN api_tokens a ON a.connection_id=c.id AND a.kind='action' `+where+` ORDER BY c.host, c.id`, args...)
	if err != nil {
		return nil, err
	}
	now := s.now()
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Connection, error) {
		var c Connection
		var ok bool
		var used *time.Time
		var ip string
		err := r.Scan(&c.ID, &c.Origin, &c.Host, &c.ApprovedBy, &c.CreatedAt, &c.UpdatedAt, &c.ExpiresAt, &c.Actions, &c.Ops, &ok, &c.LastUsed, &c.LastIP, &used, &ip)
		c.Active = ok && c.ExpiresAt != nil && !now.After(*c.ExpiresAt)
		if used != nil && (c.LastUsed == nil || used.After(*c.LastUsed)) {
			c.LastUsed, c.LastIP = used, ip
		}
		return c, err
	})
}

// Connections lists the connected consoles.
func (s *Store) Connections(ctx context.Context) ([]Connection, error) { return s.connections(ctx, "") }

// ConnectionByOrigin finds the connection of an address (ErrNotFound: this
// console does not know it).
func (s *Store) ConnectionByOrigin(ctx context.Context, origin string) (*Connection, error) {
	return oneConnection(s.connections(ctx, "WHERE c.origin=$1", origin))
}

// ConnectionByID finds a connection.
func (s *Store) ConnectionByID(ctx context.Context, id int64) (*Connection, error) {
	return oneConnection(s.connections(ctx, "WHERE c.id=$1", id))
}

func oneConnection(list []Connection, err error) (*Connection, error) {
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, ErrNotFound
	}
	return &list[0], nil
}

// EndConnection ends a connection: both tokens stop, and with the action
// token what it queued.
func (s *Store) EndConnection(ctx context.Context, id int64) (*Connection, error) {
	c, err := s.ConnectionByID(ctx, id)
	if err != nil {
		return nil, err
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lockConnections(ctx, tx); err != nil {
		return nil, err
	}
	if err := endConnection(ctx, tx, c.ID, c.Origin); err != nil {
		return nil, err
	}
	return c, tx.Commit(ctx)
}

// endConnection also drops what was allowed but not exchanged yet.
func endConnection(ctx context.Context, tx pgx.Tx, id int64, origin string) error {
	if _, err := tx.Exec(ctx, `DELETE FROM connect_codes WHERE origin=$1`, origin); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `DELETE FROM connections WHERE id=$1`, id)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// UnseenConnections lists the hosts of new connections an administrator has
// not been shown yet.
func (s *Store) UnseenConnections(ctx context.Context, userID int64) ([]string, error) {
	rows, err := s.db.Query(ctx, `SELECT host FROM connections WHERE $1 = ANY(unseen_by) ORDER BY host`, userID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// SeeConnections notes that an administrator has seen the list.
func (s *Store) SeeConnections(ctx context.Context, userID int64) error {
	_, err := s.db.Exec(ctx, `UPDATE connections SET unseen_by=array_remove(unseen_by, $1) WHERE $1 = ANY(unseen_by)`, userID)
	return err
}

// AdminEmails lists the known addresses of the enabled administrators
// except one (only directory accounts have an address).
func (s *Store) AdminEmails(ctx context.Context, except int64) ([]string, error) {
	rows, err := s.db.Query(ctx, `SELECT email FROM users WHERE role='admin' AND NOT disabled AND email<>'' AND id<>$1`, except)
	if err != nil {
		return nil, err
	}
	list, err := pgx.CollectRows(rows, pgx.RowTo[string])
	slices.Sort(list)
	return slices.Compact(list), err
}

// endDemoted takes the connection tokens of a user who is no administrator
// (any more): only an administrator can allow them, so they do not come
// back with a later promotion either.
func endDemoted(ctx context.Context, tx pgx.Tx, userID int64) error {
	for _, q := range []string{`DELETE FROM connect_codes WHERE approver=$1`, `DELETE FROM api_tokens WHERE user_id=$1 AND kind<>''`} {
		if _, err := tx.Exec(ctx, q+` AND NOT EXISTS(SELECT 1 FROM users WHERE id=$1 AND role='admin')`, userID); err != nil {
			return err
		}
	}
	return nil
}

// endTokens takes all API tokens of an account and the connections it
// allowed that are not exchanged yet. The caller holds lockConnections.
func endTokens(ctx context.Context, tx pgx.Tx, userID int64) error {
	for _, q := range []string{`DELETE FROM connect_codes WHERE approver=$1`, `DELETE FROM api_tokens WHERE user_id=$1`} {
		if _, err := tx.Exec(ctx, q, userID); err != nil {
			return err
		}
	}
	return nil
}
