// Package store is the PostgreSQL storage of the WatchZit server.
package store

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrations embed.FS

// ErrNotFound is returned when a row does not exist.
var ErrNotFound = errors.New("not found")

// ErrConflict is returned when a unique name is already taken.
var ErrConflict = errors.New("already exists")

// Store wraps the connection pool.
type Store struct {
	db  *pgxpool.Pool
	box *box
	now func() time.Time
	log *slog.Logger

	names nameBook // addresses of devices added by name
}

// Open connects to PostgreSQL and applies pending migrations.
func Open(ctx context.Context, url string) (*Store, error) {
	s, err := Connect(ctx, url)
	if err != nil {
		return nil, err
	}
	if err := s.migrate(ctx); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

// Connect connects to PostgreSQL without changing the database (a backup
// before an update migrates it).
func Connect(ctx context.Context, url string) (*Store, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, err
	}
	cfg.MaxConns = 20
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	ctx2, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := pool.Ping(ctx2); err != nil {
		pool.Close()
		return nil, fmt.Errorf("database: %w", err)
	}
	return &Store{db: pool, now: time.Now, log: slog.Default()}, nil
}

// AppliedSchema is the newest migration applied to the database, 0 for an
// empty database.
func (s *Store) AppliedSchema(ctx context.Context) (int, error) {
	var exists bool
	if err := s.db.QueryRow(ctx, `SELECT to_regclass('schema_migrations') IS NOT NULL`).Scan(&exists); err != nil || !exists {
		return 0, err
	}
	var v int
	err := s.db.QueryRow(ctx, `SELECT coalesce(max(version), 0) FROM schema_migrations`).Scan(&v)
	return v, err
}

// Close closes the pool.
func (s *Store) Close() { s.db.Close() }

// Pool is the underlying pool (tests).
func (s *Store) Pool() *pgxpool.Pool { return s.db }

// SetLogger replaces the logger.
func (s *Store) SetLogger(log *slog.Logger) { s.log = log }

// SetClock replaces the clock (tests).
func (s *Store) SetClock(now func() time.Time) { s.now = now }

func (s *Store) migrate(ctx context.Context) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := migrateTx(ctx, tx, 0); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// migrationLock keeps two servers (or a restore) from migrating at once.
const migrationLock = 7263001

// migrateTx applies the pending migrations in tx, up to version upTo (0:
// all of them).
func migrateTx(ctx context.Context, tx pgx.Tx, upTo int) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, migrationLock); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version int PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		return err
	}
	var cur int
	if err := tx.QueryRow(ctx, `SELECT COALESCE(max(version),0) FROM schema_migrations`).Scan(&cur); err != nil {
		return err
	}
	names, err := fs.Glob(migrations, "migrations/*.sql")
	if err != nil {
		return err
	}
	sort.Strings(names)
	for _, n := range names {
		base := strings.TrimPrefix(n, "migrations/")
		v, err := strconv.Atoi(strings.SplitN(base, "_", 2)[0])
		if err != nil {
			return fmt.Errorf("migration %s: bad name", n)
		}
		if v <= cur || (upTo > 0 && v > upTo) {
			continue
		}
		sqlText, err := migrations.ReadFile(n)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, string(sqlText)); err != nil {
			return fmt.Errorf("migration %s: %w", base, err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations(version) VALUES($1)`, v); err != nil {
			return err
		}
	}
	return nil
}

// SchemaVersion is the newest migration this program has.
func SchemaVersion() int {
	names, _ := fs.Glob(migrations, "migrations/*.sql")
	best := 0
	for _, n := range names {
		if v, err := strconv.Atoi(strings.SplitN(strings.TrimPrefix(n, "migrations/"), "_", 2)[0]); err == nil && v > best {
			best = v
		}
	}
	return best
}

func notFound(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

// isUnique reports a unique-constraint violation.
func isUnique(err error) bool {
	return err != nil && strings.Contains(err.Error(), "SQLSTATE 23505")
}

// RefusedOne reports an error about the data of one statement (a text or
// value the database does not take, a constraint): the database itself
// works and other statements can go on. A lost connection, a server that
// stops, a full disk and the like are not of this kind.
func RefusedOne(err error) bool {
	var pe *pgconn.PgError
	if !errors.As(err, &pe) || len(pe.Code) != 5 {
		return false
	}
	switch pe.Code[:2] {
	case "08", "25", "28", "53", "57", "58", "F0", "XX":
		return false
	}
	return true
}

// isFK reports a foreign-key violation.
func isFK(err error) bool {
	return err != nil && strings.Contains(err.Error(), "SQLSTATE 23503")
}
