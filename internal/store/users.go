package store

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/max-zit/watchzit/internal/auth"
)

// Roles.
const (
	RoleAdmin    = "admin"    // everything, including users and settings
	RoleOperator = "operator" // manage devices, checks, maps and alerts
	RoleViewer   = "viewer"   // view only
)

// ValidRole reports a known role.
func ValidRole(r string) bool { return r == RoleAdmin || r == RoleOperator || r == RoleViewer }

// User is a console account.
type User struct {
	ID                 int64
	Username           string
	DisplayName        string
	Role               string
	TOTPEnabled        bool
	MustChangePassword bool
	Disabled           bool
	Lang               string
	CreatedAt          time.Time
	LastLoginAt        *time.Time
	Source             string // local, ldap or sso
	Email              string
	Home               string // start page: "" (overview), "map:<id>" or "dashboard:<id>"
	Linked             bool   // to an identity of the single sign-on provider
}

// IsAdmin reports the admin role.
func (u *User) IsAdmin() bool { return u != nil && u.Role == RoleAdmin }

// CanWrite reports whether the user may change things (not a viewer).
func (u *User) CanWrite() bool { return u != nil && (u.Role == RoleAdmin || u.Role == RoleOperator) }

var usernameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{1,63}$`)

// ValidUsername checks the allowed characters of a username.
func ValidUsername(u string) error {
	if !usernameRE.MatchString(u) {
		return errors.New("the username must be 2–64 characters: letters, digits, dot, dash, underscore or @")
	}
	return nil
}

const userCols = `id, username, display_name, role, totp_enabled, must_change_password, disabled, lang, created_at, last_login_at, source, email, home, sso_subject<>''`

func scanUser(row interface{ Scan(...any) error }) (*User, error) {
	u := &User{}
	err := row.Scan(&u.ID, &u.Username, &u.DisplayName, &u.Role, &u.TOTPEnabled, &u.MustChangePassword,
		&u.Disabled, &u.Lang, &u.CreatedAt, &u.LastLoginAt, &u.Source, &u.Email, &u.Home, &u.Linked)
	return u, err
}

// UserCount is the number of accounts (0 = setup not done).
func (s *Store) UserCount(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRow(ctx, `SELECT count(*) FROM users`).Scan(&n)
	return n, err
}

// NewUser describes an account to create.
type NewUser struct {
	Username, DisplayName, Password, Role string
	MustChangePassword                    bool
}

// CreateFirstAdmin creates the first administrator, only while there is no
// account at all (ErrConflict otherwise: two set-ups at the same moment
// make one administrator).
func (s *Store) CreateFirstAdmin(ctx context.Context, n NewUser) (*User, error) {
	n.Role = RoleAdmin
	return s.createUser(ctx, n, true)
}

// CreateUser adds an account. The second factor is set up at the first sign-in.
func (s *Store) CreateUser(ctx context.Context, n NewUser) (*User, error) {
	return s.createUser(ctx, n, false)
}

func (s *Store) createUser(ctx context.Context, n NewUser, first bool) (*User, error) {
	n.Username = strings.TrimSpace(n.Username)
	if err := ValidUsername(n.Username); err != nil {
		return nil, err
	}
	if !ValidRole(n.Role) {
		return nil, errors.New("unknown role")
	}
	if err := auth.CheckPasswordPolicy(n.Password); err != nil {
		return nil, err
	}
	h, err := auth.HashPassword(n.Password)
	if err != nil {
		return nil, err
	}
	var id int64
	err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if first {
			if _, err := tx.Exec(ctx, `LOCK TABLE users IN SHARE ROW EXCLUSIVE MODE`); err != nil {
				return err
			}
			var any bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users)`).Scan(&any); err != nil {
				return err
			}
			if any {
				return ErrConflict
			}
		}
		return tx.QueryRow(ctx, `INSERT INTO users(username, display_name, password_hash, role, must_change_password)
			VALUES($1,$2,$3,$4,$5) RETURNING id`, n.Username, strings.TrimSpace(n.DisplayName), h, n.Role, n.MustChangePassword).Scan(&id)
	})
	if isUnique(err) {
		return nil, ErrConflict
	}
	if err != nil {
		return nil, err
	}
	return s.UserByID(ctx, id)
}

// UserByID loads an account.
func (s *Store) UserByID(ctx context.Context, id int64) (*User, error) {
	u, err := scanUser(s.db.QueryRow(ctx, `SELECT `+userCols+` FROM users WHERE id=$1`, id))
	if err != nil {
		return nil, notFound(err)
	}
	return u, nil
}

// Users lists all accounts.
func (s *Store) Users(ctx context.Context) ([]*User, error) {
	rows, err := s.db.Query(ctx, `SELECT `+userCols+` FROM users ORDER BY lower(username)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// CheckPassword verifies a sign-in. It returns ErrNotFound for unknown or
// disabled users and for a wrong password, and spends the same time in
// every case. When the server is too busy to check the password soon it
// returns auth.ErrBusy.
func (s *Store) CheckPassword(ctx context.Context, username, password string) (*User, error) {
	var id int64
	var hash string
	var disabled bool
	err := s.db.QueryRow(ctx, `SELECT id, password_hash, disabled FROM users WHERE lower(username)=lower($1) AND source='local'`, strings.TrimSpace(username)).
		Scan(&id, &hash, &disabled)
	if err != nil {
		if berr := auth.BurnTime(ctx, password); berr != nil && errors.Is(notFound(err), ErrNotFound) {
			return nil, berr // busy: as a known user would be
		}
		return nil, notFound(err)
	}
	ok, err := auth.VerifyPasswordContext(ctx, hash, password)
	if err != nil {
		return nil, err
	}
	if !ok || disabled {
		return nil, ErrNotFound
	}
	return s.UserByID(ctx, id)
}

// SetPassword changes a password and signs the user out everywhere else
// (keepSession is the hash of the session to keep, or ""). With a session to
// keep it is the change of a signed-in user: one whose session ended
// meanwhile, for example by an administrator's reset, changes nothing
// (ErrNotFound).
func (s *Store) SetPassword(ctx context.Context, userID int64, password string, mustChange bool, keepSession string) error {
	if err := auth.CheckPasswordPolicy(password); err != nil {
		return err
	}
	h, err := auth.HashPassword(password)
	if err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if err := lockConnections(ctx, tx); err != nil {
			return err
		}
		if keepSession != "" {
			if _, err := lockSession(ctx, tx, userID, keepSession, StageFull); err != nil {
				return err
			}
		}
		tag, err := tx.Exec(ctx, `UPDATE users SET password_hash=$2, must_change_password=$3 WHERE id=$1`, userID, h, mustChange)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		_, err = tx.Exec(ctx, `DELETE FROM sessions WHERE user_id=$1 AND token_hash<>$2`, userID, keepSession)
		if err == nil && mustChange {
			// an administrator's reset (the account may be in wrong hands)
			err = endTokens(ctx, tx, userID)
		}
		return err
	})
}

// UpdateUser changes the name, role and state of an account.
func (s *Store) UpdateUser(ctx context.Context, id int64, displayName, role string, disabled bool) error {
	if !ValidRole(role) {
		return errors.New("unknown role")
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := lockConnections(ctx, tx); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE users SET display_name=$2, role=$3, disabled=$4 WHERE id=$1`,
		id, strings.TrimSpace(displayName), role, disabled)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	// A guard against removing the last way in.
	var admins int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM users WHERE role='admin' AND NOT disabled`).Scan(&admins); err != nil {
		return err
	}
	if admins == 0 {
		return errors.New("at least one enabled administrator must remain")
	}
	if err := endDemoted(ctx, tx, id); err != nil {
		return err
	}
	if disabled {
		// a disabled account keeps no way in: sessions and API tokens end
		if _, err := tx.Exec(ctx, `DELETE FROM sessions WHERE user_id=$1`, id); err != nil {
			return err
		}
		if err := endTokens(ctx, tx, id); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// SetLang stores the console language of a user.
func (s *Store) SetLang(ctx context.Context, userID int64, lang string) error {
	_, err := s.db.Exec(ctx, `UPDATE users SET lang=$2 WHERE id=$1`, userID, lang)
	return err
}

// SetHome stores the page a user starts on.
func (s *Store) SetHome(ctx context.Context, userID int64, home string) error {
	if home != "" && !homeRE.MatchString(home) {
		return errors.New("unknown start page")
	}
	_, err := s.db.Exec(ctx, `UPDATE users SET home=$2 WHERE id=$1`, userID, home)
	return err
}

var homeRE = regexp.MustCompile(`^(map|dashboard):[1-9][0-9]{0,17}$`)

// MarkLogin records a successful sign-in.
func (s *Store) MarkLogin(ctx context.Context, userID int64) error {
	_, err := s.db.Exec(ctx, `UPDATE users SET last_login_at=$2 WHERE id=$1`, userID, s.now())
	return err
}

// Account sources.
const (
	SourceLocal = "local"
	SourceLDAP  = "ldap"
	SourceSSO   = "sso"
)

// ErrOtherSource: the username belongs to an account of another source (a
// local account cannot be taken over by a directory sign-in).
var ErrOtherSource = errors.New("the account exists with another sign-in method")

// DirectoryUser is an account as a directory describes it at sign-in.
type DirectoryUser struct {
	Source                       string
	Username, DisplayName, Email string
	Role                         string
	// Issuer and Subject name the identity at a single sign-on provider by
	// a value that never changes ("" = the provider gives none)
	Issuer, Subject string
}

// ErrOtherIdentity: the user name belongs to an account that is linked to
// another identity of the same provider (somebody renamed, or a new person
// with an old name). An administrator removes the link.
var ErrOtherIdentity = fmt.Errorf("the account belongs to another identity of the provider") // (the console says it in its own words)

// UpsertDirectoryUser creates a directory account at its first sign-in and
// refreshes its name and role at every later one (the directory decides).
// Disabled accounts stay disabled.
func (s *Store) UpsertDirectoryUser(ctx context.Context, d DirectoryUser) (*User, error) {
	d.Username = strings.TrimSpace(d.Username)
	if err := ValidUsername(d.Username); err != nil {
		return nil, err
	}
	if !ValidRole(d.Role) || (d.Source != SourceLDAP && d.Source != SourceSSO) {
		return nil, errors.New("bad directory account")
	}
	display, email := cutText(strings.TrimSpace(d.DisplayName), 200), cutText(strings.TrimSpace(d.Email), 200)
	var id int64
	var source, issuer, subject string
	if d.Issuer == "" || d.Subject == "" {
		d.Issuer, d.Subject = "", ""
	}
	// the identity decides, whatever the provider calls the user today;
	// without one, or for an account not linked yet, the user name does
	err := pgx.ErrNoRows
	if d.Subject != "" {
		err = s.db.QueryRow(ctx, `SELECT id, source, sso_issuer, sso_subject FROM users WHERE sso_issuer=$1 AND sso_subject=$2`, d.Issuer, d.Subject).Scan(&id, &source, &issuer, &subject)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		err = s.db.QueryRow(ctx, `SELECT id, source, sso_issuer, sso_subject FROM users WHERE lower(username)=lower($1)`, d.Username).Scan(&id, &source, &issuer, &subject)
	}
	switch {
	case err == nil && source != d.Source:
		return nil, ErrOtherSource
	case err == nil && d.Subject != "" && subject != "" && issuer == d.Issuer && subject != d.Subject:
		return nil, ErrOtherIdentity
	case err == nil:
		err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
			if err := lockConnections(ctx, tx); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE users SET display_name=$2, email=$3, role=$4 WHERE id=$1`, id, display, email, d.Role); err != nil {
				return err
			}
			if d.Subject != "" {
				// link it, unless another sign-in linked it to somebody else meanwhile
				tag, err := tx.Exec(ctx, `UPDATE users SET sso_issuer=$2, sso_subject=$3 WHERE id=$1 AND sso_issuer=$4 AND sso_subject=$5`, id, d.Issuer, d.Subject, issuer, subject)
				if err != nil {
					return err
				}
				if tag.RowsAffected() == 0 {
					return ErrOtherIdentity
				}
			}
			return endDemoted(ctx, tx, id)
		})
	case errors.Is(err, pgx.ErrNoRows):
		// no password of its own: the directory checks it
		err = s.db.QueryRow(ctx, `INSERT INTO users(username, display_name, email, password_hash, role, source, sso_issuer, sso_subject) VALUES($1,$2,$3,'!',$4,$5,$6,$7)
			ON CONFLICT DO NOTHING RETURNING id`, d.Username, display, email, d.Role, d.Source, d.Issuer, d.Subject).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return s.UpsertDirectoryUser(ctx, d) // created meanwhile by another sign-in
		}
	}
	if err != nil {
		return nil, err
	}
	return s.UserByID(ctx, id)
}

// UnlinkIdentity forgets which identity of the single sign-on provider an
// account belongs to: the next sign-in with its user name links it again.
func (s *Store) UnlinkIdentity(ctx context.Context, userID int64) error {
	tag, err := s.db.Exec(ctx, `UPDATE users SET sso_issuer='', sso_subject='' WHERE id=$1 AND sso_subject<>''`, userID)
	if err == nil && tag.RowsAffected() == 0 {
		err = ErrNotFound
	}
	return err
}

// EndSource ends all sessions and API tokens of the accounts of a sign-in
// method that is switched off, and returns how many accounts had one.
func (s *Store) EndSource(ctx context.Context, source string) (int, error) {
	n := 0
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if err := lockConnections(ctx, tx); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT id FROM users WHERE source=$1 ORDER BY id FOR UPDATE`, source)
		if err != nil {
			return err
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
		if err != nil {
			return err
		}
		for _, id := range ids {
			var had bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sessions WHERE user_id=$1) OR EXISTS(SELECT 1 FROM api_tokens WHERE user_id=$1)`, id).Scan(&had); err != nil {
				return err
			}
			if !had {
				continue
			}
			n++
			if _, err := tx.Exec(ctx, `DELETE FROM sessions WHERE user_id=$1`, id); err != nil {
				return err
			}
			if err := endTokens(ctx, tx, id); err != nil {
				return err
			}
		}
		return nil
	})
	return n, err
}

// UserSource is the sign-in method of a username ("" when there is none).
func (s *Store) UserSource(ctx context.Context, username string) string {
	var src string
	_ = s.db.QueryRow(ctx, `SELECT source FROM users WHERE lower(username)=lower($1)`, strings.TrimSpace(username)).Scan(&src)
	return src
}

// UpdateNoticeHidden returns the version whose update notice the user hid
// and until when (nil when never hidden).
func (s *Store) UpdateNoticeHidden(ctx context.Context, userID int64) (string, *time.Time, error) {
	var v string
	var until *time.Time
	err := s.db.QueryRow(ctx, `SELECT update_hidden_version, update_hidden_until FROM users WHERE id=$1`, userID).Scan(&v, &until)
	return v, until, err
}

// HideUpdateNotice hides the update notice of version for a user until the
// given time.
func (s *Store) HideUpdateNotice(ctx context.Context, userID int64, version string, until time.Time) error {
	_, err := s.db.Exec(ctx, `UPDATE users SET update_hidden_version=$2, update_hidden_until=$3 WHERE id=$1`, userID, version, until)
	return err
}
