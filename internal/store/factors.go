package store

import (
	"context"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"

	"github.com/max-zit/watchzit/internal/auth"
)

// The second factor of an account: authenticator apps (at least one, the
// first is set up at the first sign-in), security keys beside them, and
// recovery codes.

// Limits per account. Each app adds a code that is right at a time, so
// their number stays small.
const (
	MaxAuthenticators = 5
	MaxSecurityKeys   = 10
)

// ErrLastAuthenticator: the only app of an account cannot be removed.
var ErrLastAuthenticator = fmt.Errorf("the last authenticator app stays") // (the console says these in its own words)

// Authenticator is an authenticator app: a TOTP secret with a replay guard
// of its own.
type Authenticator struct {
	ID         int64
	Name       string // "" for one set up at the sign-in and not named
	Secret     string // decrypted
	LastStep   int64
	CreatedAt  *time.Time // nil for one from before 1.14
	LastUsedAt *time.Time
}

// SecurityKey is a registered security key or passkey.
type SecurityKey struct {
	ID         string // credential id (base64url)
	RPID       string // the host name it works for
	Name       string
	PublicKey  []byte // PKIX
	Alg        int
	SignCount  uint32
	CreatedAt  time.Time
	LastUsedAt *time.Time
}

// TwoFactor is a user's second factor state.
type TwoFactor struct {
	Enabled bool
	Apps    []Authenticator
	Codes   int // unused recovery codes
}

// GetTwoFactor loads the state and decrypts the secrets of the apps.
func (s *Store) GetTwoFactor(ctx context.Context, userID int64) (TwoFactor, error) {
	var t TwoFactor
	if err := s.db.QueryRow(ctx, `SELECT totp_enabled, cardinality(recovery_codes) FROM users WHERE id=$1`, userID).Scan(&t.Enabled, &t.Codes); err != nil {
		return t, notFound(err)
	}
	rows, err := s.db.Query(ctx, `SELECT id, name, secret, last_step, created_at, last_used_at FROM authenticators WHERE user_id=$1 ORDER BY id`, userID)
	if err != nil {
		return t, err
	}
	t.Apps, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Authenticator, error) {
		var a Authenticator
		var sealed string
		if err := r.Scan(&a.ID, &a.Name, &sealed, &a.LastStep, &a.CreatedAt, &a.LastUsedAt); err != nil {
			return a, err
		}
		var err error
		a.Secret, err = s.box.open("users.totp_secret", sealed) // (the purpose they were sealed with before they moved)
		return a, err
	})
	return t, err
}

// FactorName is the name of an app or key as it is kept: 60 characters, no
// control characters.
func FactorName(name string) string {
	name = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return -1
		}
		return r
	}, name)
	r := []rune(strings.TrimSpace(name))
	return strings.TrimSpace(string(r[:min(len(r), 60)]))
}

// lockSession locks the account (against a reset, a password change and
// another change of its factors) and makes sure that the session that asks
// still exists: one that ended meanwhile changes nothing any more
// (ErrNotFound). It reports whether the second factor is set up.
func lockSession(ctx context.Context, tx pgx.Tx, userID int64, session, stage string) (on bool, err error) {
	if err := tx.QueryRow(ctx, `SELECT totp_enabled FROM users WHERE id=$1 AND NOT disabled FOR UPDATE`, userID).Scan(&on); err != nil {
		return false, notFound(err)
	}
	// (a statement of its own: it sees what ended while this one waited)
	var live bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM sessions WHERE token_hash=$2 AND user_id=$1 AND stage=$3)`, userID, session, stage).Scan(&live); err != nil {
		return false, err
	}
	if !live {
		return false, ErrNotFound
	}
	return on, nil
}

func (s *Store) insertApp(ctx context.Context, tx pgx.Tx, userID int64, name, secret string, step int64) error {
	_, err := tx.Exec(ctx, `INSERT INTO authenticators(user_id, name, secret, last_step, created_at, last_used_at) VALUES($1,$2,$3,$4,$5,$5)`,
		userID, FactorName(name), s.box.seal("users.totp_secret", secret), step, s.now())
	return err
}

// EnableTOTP sets up the second factor at the sign-in (session waits for
// it): the first app, confirmed by the code of step, and the hashes of new
// recovery codes.
func (s *Store) EnableTOTP(ctx context.Context, userID int64, session, name, secret string, step int64, recoveryHashes []string) error {
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		on, err := lockSession(ctx, tx, userID, session, StageMFA)
		if err != nil {
			return err
		}
		if on {
			return ErrConflict
		}
		if _, err := tx.Exec(ctx, `DELETE FROM authenticators WHERE user_id=$1`, userID); err != nil {
			return err
		}
		if err := s.insertApp(ctx, tx, userID, name, secret, step); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE users SET totp_enabled=true, recovery_codes=$2 WHERE id=$1`, userID, recoveryHashes)
		return err
	})
}

// lockApps is lockSession for a signed-in user with a second factor; it
// counts the apps. Without a second factor (reset meanwhile) it is
// ErrNotFound: that is set up at the sign-in.
func lockApps(ctx context.Context, tx pgx.Tx, userID int64, session string) (int, error) {
	on, err := lockSession(ctx, tx, userID, session, StageFull)
	if err != nil {
		return 0, err
	}
	if !on {
		return 0, ErrNotFound
	}
	var n int
	err = tx.QueryRow(ctx, `SELECT count(*) FROM authenticators WHERE user_id=$1`, userID).Scan(&n)
	return n, err
}

// AddAuthenticator adds a further app whose secret was confirmed by the
// code of step. ErrConflict: as many as possible already.
func (s *Store) AddAuthenticator(ctx context.Context, userID int64, session, name, secret string, step int64) error {
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		n, err := lockApps(ctx, tx, userID, session)
		if err != nil {
			return err
		}
		if n >= MaxAuthenticators {
			return ErrConflict
		}
		return s.insertApp(ctx, tx, userID, name, secret, step)
	})
}

// RemoveAuthenticator removes an app, never the last one.
func (s *Store) RemoveAuthenticator(ctx context.Context, userID int64, session string, id int64) (name string, err error) {
	err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		n, err := lockApps(ctx, tx, userID, session)
		if err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `DELETE FROM authenticators WHERE id=$1 AND user_id=$2 RETURNING name`, id, userID).Scan(&name); err != nil {
			return notFound(err)
		}
		if n <= 1 {
			return ErrLastAuthenticator // (rolled back)
		}
		return nil
	})
	return name, err
}

// RenameFactor names an app or a security key.
func (s *Store) RenameFactor(ctx context.Context, userID int64, key bool, id, name string) error {
	q := `UPDATE authenticators SET name=$3 WHERE id::text=$1 AND user_id=$2`
	if key {
		q = `UPDATE security_keys SET name=$3 WHERE id=$1 AND user_id=$2`
	}
	tag, err := s.db.Exec(ctx, q, id, userID, FactorName(name))
	if err == nil && tag.RowsAffected() == 0 {
		err = ErrNotFound
	}
	return err
}

// UseTOTPStep records the last accepted step of an app; it fails when
// another request used the same or a later step in the meantime (no
// replay), or when the app was removed.
func (s *Store) UseTOTPStep(ctx context.Context, userID, id, step int64) (bool, error) {
	tag, err := s.db.Exec(ctx, `UPDATE authenticators SET last_step=$3, last_used_at=$4 WHERE id=$1 AND user_id=$2 AND last_step<$3`, id, userID, step, s.now())
	return err == nil && tag.RowsAffected() == 1, err
}

// UseRecoveryCode consumes a recovery code.
func (s *Store) UseRecoveryCode(ctx context.Context, userID int64, code string) (bool, error) {
	h := auth.HashRecoveryCode(code)
	tag, err := s.db.Exec(ctx, `UPDATE users SET recovery_codes=array_remove(recovery_codes,$2) WHERE id=$1 AND $2=ANY(recovery_codes)`, userID, h)
	return err == nil && tag.RowsAffected() == 1, err
}

// SetRecoveryCodes replaces the recovery codes, for a session that is still
// signed in.
func (s *Store) SetRecoveryCodes(ctx context.Context, userID int64, session string, hashes []string) error {
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if _, err := lockApps(ctx, tx, userID, session); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE users SET recovery_codes=$2 WHERE id=$1`, userID, hashes)
		return err
	})
}

// ResetTwoFactor removes the second factor (an administrator does this for
// a user who lost the phone): all apps, security keys and recovery codes.
// The user sets it up again at the next sign-in. The sessions and API
// tokens of the account end (it may be in wrong hands). All of it happens
// together or not at all.
func (s *Store) ResetTwoFactor(ctx context.Context, userID int64) error {
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if err := lockConnections(ctx, tx); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE users SET totp_enabled=false, recovery_codes='{}' WHERE id=$1`, userID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		for _, q := range []string{`DELETE FROM authenticators WHERE user_id=$1`, `DELETE FROM security_keys WHERE user_id=$1`, `DELETE FROM sessions WHERE user_id=$1`} {
			if _, err := tx.Exec(ctx, q, userID); err != nil {
				return err
			}
		}
		return endTokens(ctx, tx, userID)
	})
}

// SecurityKeys lists the keys of a user.
func (s *Store) SecurityKeys(ctx context.Context, userID int64) ([]SecurityKey, error) {
	rows, err := s.db.Query(ctx, `SELECT id, rp_id, name, public_key, alg, sign_count, created_at, last_used_at FROM security_keys WHERE user_id=$1 ORDER BY created_at, id`, userID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (SecurityKey, error) {
		var k SecurityKey
		err := r.Scan(&k.ID, &k.RPID, &k.Name, &k.PublicKey, &k.Alg, &k.SignCount, &k.CreatedAt, &k.LastUsedAt)
		return k, err
	})
}

// ErrKeyLimit: as many security keys as possible already.
var ErrKeyLimit = fmt.Errorf("the account has as many security keys as possible")

// AddSecurityKey registers a key. ErrConflict: it is registered already.
func (s *Store) AddSecurityKey(ctx context.Context, userID int64, session string, k SecurityKey) error {
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if _, err := lockApps(ctx, tx, userID, session); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM security_keys WHERE user_id=$1`, userID).Scan(&n); err != nil {
			return err
		}
		if n >= MaxSecurityKeys {
			return ErrKeyLimit
		}
		_, err := tx.Exec(ctx, `INSERT INTO security_keys(id, user_id, rp_id, name, public_key, alg, sign_count, created_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
			k.ID, userID, k.RPID, FactorName(k.Name), k.PublicKey, k.Alg, int64(k.SignCount), s.now())
		if isUnique(err) {
			return ErrConflict
		}
		return err
	})
}

// UseSecurityKey records a use and the new signature counter. False: the
// key was removed, or another request used the same counter meanwhile.
func (s *Store) UseSecurityKey(ctx context.Context, userID int64, id string, count uint32) (bool, error) {
	tag, err := s.db.Exec(ctx, `UPDATE security_keys SET sign_count=$3, last_used_at=$4 WHERE id=$1 AND user_id=$2 AND (sign_count<$3 OR (sign_count=0 AND $3=0))`,
		id, userID, int64(count), s.now())
	return err == nil && tag.RowsAffected() == 1, err
}

// RemoveSecurityKey removes a key; the apps stay, so the account always
// keeps a second factor.
func (s *Store) RemoveSecurityKey(ctx context.Context, userID int64, session, id string) (name string, err error) {
	err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if _, err := lockApps(ctx, tx, userID, session); err != nil {
			return err
		}
		return notFound(tx.QueryRow(ctx, `DELETE FROM security_keys WHERE id=$1 AND user_id=$2 RETURNING name`, id, userID).Scan(&name))
	})
	return name, err
}
