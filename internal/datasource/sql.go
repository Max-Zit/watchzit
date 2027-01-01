package datasource

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	mssql "github.com/microsoft/go-mssqldb"
)

// hostPort adds the default port of the kind when the address has none.
func hostPort(addr, port string) string {
	addr = strings.TrimSpace(addr)
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	return net.JoinHostPort(strings.Trim(addr, "[]"), port)
}

// openSQL opens one connection to a SQL data source.
func openSQL(c Config) (*sql.DB, error) {
	if strings.TrimSpace(c.Address) == "" {
		return nil, errors.New("the address is empty")
	}
	var db *sql.DB
	switch c.Kind {
	case Postgres:
		mode := map[string]string{"": "prefer", "require": "require", "verify": "verify-full", "disable": "disable"}[c.TLS]
		if mode == "" {
			mode = "prefer"
		}
		u := url.URL{Scheme: "postgres", User: url.UserPassword(c.User, c.Secret), Host: hostPort(c.Address, "5432"), Path: "/" + c.Database,
			RawQuery: url.Values{"sslmode": {mode}, "connect_timeout": {"10"}, "application_name": {"WatchZit"}}.Encode()}
		cfg, err := pgx.ParseConfig(u.String())
		if err != nil {
			return nil, errors.New("invalid PostgreSQL address")
		}
		cfg.MaxProtocolMessageBodyLen = MaxBody // one row
		if mode == "prefer" {
			NoClearPassword(&cfg.Config)
		}
		db = stdlib.OpenDB(*cfg)
	case MySQL:
		cfg := mysql.NewConfig()
		cfg.Net, cfg.Addr, cfg.User, cfg.Passwd, cfg.DBName = "tcp", hostPort(c.Address, "3306"), c.User, c.Secret, c.Database
		cfg.ParseTime, cfg.Loc, cfg.Timeout = true, time.UTC, 10*time.Second
		cfg.Params = map[string]string{"time_zone": "'+00:00'"}
		cfg.TLSConfig = map[string]string{"": "preferred", "require": "skip-verify", "verify": "true", "disable": "false"}[c.TLS]
		if cfg.TLSConfig == "" {
			cfg.TLSConfig = "preferred"
		}
		conn, err := mysql.NewConnector(cfg)
		if err != nil {
			return nil, err
		}
		db = sql.OpenDB(conn)
	case MSSQL:
		q := url.Values{"app name": {"WatchZit"}, "dial timeout": {"10"}}
		if c.Database != "" {
			q.Set("database", c.Database)
		}
		switch c.TLS {
		case "verify":
			q.Set("encrypt", "true")
		case "disable":
			q.Set("encrypt", "disable")
		default:
			q.Set("encrypt", "true")
			q.Set("TrustServerCertificate", "true")
		}
		u := url.URL{Scheme: "sqlserver", User: url.UserPassword(c.User, c.Secret), Host: hostPort(c.Address, "1433"), RawQuery: q.Encode()}
		conn, err := mssql.NewConnector(u.String())
		if err != nil {
			return nil, errors.New("invalid SQL Server address")
		}
		db = sql.OpenDB(conn)
	default:
		return nil, ErrKind
	}
	db.SetMaxOpenConns(1)
	db.SetConnMaxLifetime(time.Minute)
	return db, nil
}

// ErrClearPassword: a PostgreSQL server asked for the password itself (not a
// proof of it, as with SCRAM) on a connection that is not encrypted.
var ErrClearPassword = errors.New("the server offers no TLS and asks for the password in clear text: not sent (turn on TLS or scram-sha-256 on the server)")

const noClearPassword = "!password"

// NoClearPassword makes a PostgreSQL connection that uses TLS only when it is
// offered refuse to send the password in clear text without it (but for a
// server on this machine: nothing goes over a network there).
func NoClearPassword(c *pgconn.Config) {
	c.AfterNetConnect = func(_ context.Context, c *pgconn.Config, nc net.Conn) (net.Conn, error) {
		// this runs once per try, before the server asks for the password
		c.RequireAuth = noClearPassword
		_, enc := nc.(*tls.Conn)
		if a, ok := nc.RemoteAddr().(*net.TCPAddr); enc || ok && a.IP.IsLoopback() {
			c.RequireAuth = ""
		}
		return nc, nil
	}
}

// ClearPasswordRefused tells whether a connection failed for that.
func ClearPasswordRefused(err error) bool {
	return err != nil && strings.Contains(err.Error(), `requirement "`+noClearPassword+`" failed`)
}

// openDB opens a SQL data source (tests replace it).
var openDB = openSQL

func testSQL(ctx context.Context, c Config) error {
	db, err := openSQL(c)
	if err != nil {
		return err
	}
	defer db.Close()
	var one int
	return sqlErr(db.QueryRowContext(ctx, "SELECT 1").Scan(&one))
}

// sqlErr says a refused clear-text password in plain words.
func sqlErr(err error) error {
	if ClearPasswordRefused(err) {
		return ErrClearPassword
	}
	return err
}

var (
	reTimeFilter = regexp.MustCompile(`\$__timeFilter\(\s*([^)]+?)\s*\)`)
	reTimeGroup  = regexp.MustCompile(`\$__timeGroup\(\s*([^),]+?)\s*(?:,\s*([0-9]+)\s*)?\)`)
)

// Expand replaces the time macros of a SQL query:
//
//	$__timeFilter(col)  col between the start and end of the range
//	$__timeGroup(col)   col rounded down to the graph interval (or ", seconds")
//	$__timeFrom, $__timeTo, $__unixFrom, $__unixTo, $__interval_s
func Expand(kind, q string, r Request) string {
	from, to := r.From.UTC(), r.To.UTC()
	step := int64(r.Step() / time.Second)
	lit := func(t time.Time) string {
		switch kind {
		case Postgres:
			return "'" + t.Format("2006-01-02 15:04:05") + "+00'::timestamptz"
		case MSSQL:
			return "CAST('" + t.Format("2006-01-02T15:04:05") + "' AS datetime2)"
		}
		return "'" + t.Format("2006-01-02 15:04:05") + "'"
	}
	group := func(col string, n int64) string {
		s := strconv.FormatInt(n, 10)
		switch kind {
		case Postgres:
			return "to_timestamp(floor(extract(epoch from " + col + ")/" + s + ")*" + s + ")"
		case MSSQL:
			return "DATEADD(second, (DATEDIFF_BIG(second, '1970-01-01', " + col + ")/" + s + ")*" + s + ", CAST('1970-01-01' AS datetime2))"
		}
		return "FROM_UNIXTIME(FLOOR(UNIX_TIMESTAMP(" + col + ")/" + s + ")*" + s + ")"
	}
	q = reTimeFilter.ReplaceAllStringFunc(q, func(m string) string {
		col := reTimeFilter.FindStringSubmatch(m)[1]
		return "(" + col + " BETWEEN " + lit(from) + " AND " + lit(to) + ")"
	})
	q = reTimeGroup.ReplaceAllStringFunc(q, func(m string) string {
		sm := reTimeGroup.FindStringSubmatch(m)
		n := step
		if v, err := strconv.ParseInt(sm[2], 10, 64); err == nil && v > 0 {
			n = v
		}
		return group(sm[1], n)
	})
	return strings.NewReplacer(
		"$__timeFrom", lit(from), "$__timeTo", lit(to),
		"$__unixFrom", strconv.FormatInt(from.Unix(), 10), "$__unixTo", strconv.FormatInt(to.Unix(), 10),
		"$__interval_s", strconv.FormatInt(step, 10),
	).Replace(q)
}

// querySQL runs a query in a transaction that is always rolled back,
// read-only where the database has that. Its rows: a time column ("time",
// or the first one that holds times), numeric columns (one series each)
// and optionally a text column that names the series ("metric", or the
// first text one), as in long tables.
func querySQL(ctx context.Context, c Config, r Request) ([]Series, error) {
	db, err := openDB(c)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	q := Expand(c.Kind, r.Query, r)
	// SQL Server's driver has no read-only transactions: there the query
	// runs in a plain transaction that is always rolled back. That is only
	// an extra safety net (a read-only database user is what protects the
	// data), and it only holds while the query does not end the transaction
	// itself: transaction control is refused, and the transaction is checked
	// to be still open afterwards.
	if c.Kind == MSSQL {
		if kw := mssqlTxControl(q); kw != "" {
			return nil, fmt.Errorf("SQL Server queries may not contain transaction control (%s); give the data source a read-only database user", kw)
		}
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: c.Kind != MSSQL})
	if err != nil {
		return nil, sqlErr(err)
	}
	defer func() { _ = tx.Rollback() }()
	cols, table, err := readTable(ctx, tx, q)
	if err != nil {
		return nil, err
	}
	if c.Kind == MSSQL {
		var n int64
		if err := tx.QueryRowContext(ctx, "SELECT @@TRANCOUNT").Scan(&n); err != nil {
			return nil, err
		}
		if n != 1 {
			return nil, errors.New("the query ended the transaction it runs in; give the data source a read-only database user")
		}
	}
	return tableSeries(cols, table)
}

// readTable runs the query and reads its rows (at most MaxRows, and MaxBody
// bytes); the rows closed when it returns, so the transaction can run another query.
func readTable(ctx context.Context, tx *sql.Tx, q string) ([]string, [][]any, error) {
	rows, err := tx.QueryContext(ctx, q)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return nil, nil, err
	}
	var table [][]any
	size := 0
	for rows.Next() {
		if len(table) >= MaxRows {
			return nil, nil, fmt.Errorf("the query gives more than %d rows; group it by time", MaxRows)
		}
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, nil, err
		}
		for _, v := range vals {
			switch x := v.(type) {
			case []byte:
				size += len(x)
			case string:
				size += len(x)
			default:
				size += 8
			}
		}
		if size > MaxBody {
			return nil, nil, fmt.Errorf("the query gives more than %d MB; choose fewer columns or group it by time", MaxBody>>20)
		}
		table = append(table, vals)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	return cols, table, nil
}

// mssqlTxControl returns the transaction-control statement a T-SQL batch
// holds outside string literals, quoted names and comments (COMMIT,
// ROLLBACK, BEGIN TRAN/TRANSACTION/DISTRIBUTED, SAVE TRAN/TRANSACTION,
// SET IMPLICIT_TRANSACTIONS), or "" when there is none.
func mssqlTxControl(q string) string {
	var words []string
	for i := 0; i < len(q); {
		ch := q[i]
		switch {
		case ch == '\'' || ch == '"' || ch == '[':
			end := ch
			if ch == '[' {
				end = ']'
			}
			i++
			for i < len(q) {
				if q[i] == end {
					if i+1 < len(q) && q[i+1] == end { // doubled: escaped
						i += 2
						continue
					}
					break
				}
				i++
			}
			i++
			words = append(words, "") // a literal separates words
		case ch == '-' && i+1 < len(q) && q[i+1] == '-':
			for i < len(q) && q[i] != '\n' {
				i++
			}
		case ch == '/' && i+1 < len(q) && q[i+1] == '*':
			// T-SQL block comments nest
			depth := 0
			for i < len(q) {
				if q[i] == '/' && i+1 < len(q) && q[i+1] == '*' {
					depth++
					i += 2
				} else if q[i] == '*' && i+1 < len(q) && q[i+1] == '/' {
					depth--
					i += 2
					if depth == 0 {
						break
					}
				} else {
					i++
				}
			}
		case isWordByte(ch):
			j := i
			for j < len(q) && isWordByte(q[j]) {
				j++
			}
			words = append(words, strings.ToUpper(q[i:j]))
			i = j
		default:
			if !strings.ContainsRune(" \t\r\n", rune(ch)) {
				words = append(words, "") // punctuation separates words
			}
			i++
		}
	}
	for k, w := range words {
		next := ""
		if k+1 < len(words) {
			next = words[k+1]
		}
		switch w {
		case "COMMIT", "ROLLBACK":
			return w
		case "IMPLICIT_TRANSACTIONS":
			return "SET IMPLICIT_TRANSACTIONS"
		case "BEGIN":
			if next == "TRAN" || next == "TRANSACTION" || next == "DISTRIBUTED" {
				return "BEGIN " + next
			}
		case "SAVE":
			if next == "TRAN" || next == "TRANSACTION" {
				return "SAVE " + next
			}
		}
	}
	return ""
}

// isWordByte: bytes of T-SQL words and names (UTF-8 bytes count as letters).
func isWordByte(b byte) bool {
	return b == '_' || b == '@' || b == '#' || b == '$' || b >= 0x80 ||
		(b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// tableSeries turns rows into series (see querySQL).
func tableSeries(cols []string, table [][]any) ([]Series, error) {
	if len(table) == 0 {
		return []Series{}, nil
	}
	const (
		unknown = iota
		isTime
		isNum
		isText
	)
	kind := make([]int, len(cols))
	for i := range cols {
		for _, row := range table {
			v := row[i]
			if v == nil {
				continue
			}
			switch x := v.(type) {
			case time.Time:
				kind[i] = isTime
			case string, []byte:
				s := x
				if b, ok := x.([]byte); ok {
					s = string(b)
				}
				if _, ok := num(s); ok {
					kind[i] = isNum
				} else {
					kind[i] = isText
				}
			default:
				if _, ok := num(v); ok {
					kind[i] = isNum
				} else {
					kind[i] = isText
				}
			}
			break
		}
	}
	tc, mc := -1, -1
	for i, n := range cols {
		if strings.EqualFold(n, "time") || strings.EqualFold(n, "time_sec") {
			tc = i
			break
		}
	}
	if tc < 0 {
		for i := range cols {
			if kind[i] == isTime {
				tc = i
				break
			}
		}
	}
	if tc < 0 {
		return nil, errors.New("the query gives no time column (name one time)")
	}
	for i, n := range cols {
		if i != tc && strings.EqualFold(n, "metric") {
			mc = i
		}
	}
	if mc < 0 {
		for i := range cols {
			if i != tc && kind[i] == isText {
				mc = i
				break
			}
		}
	}
	var vcs []int
	for i := range cols {
		if i != tc && i != mc && kind[i] != isText {
			vcs = append(vcs, i)
		}
	}
	if len(vcs) == 0 {
		return nil, errors.New("the query gives no numeric column")
	}
	idx := map[string]int{}
	var out []Series
	for _, row := range table {
		t, ok := unixOf(row[tc])
		if !ok {
			continue
		}
		prefix := ""
		if mc >= 0 {
			prefix = fmt.Sprint(row[mc])
			if b, ok := row[mc].([]byte); ok {
				prefix = string(b)
			}
		}
		for _, vc := range vcs {
			name := cols[vc]
			if mc >= 0 {
				name = prefix
				if len(vcs) > 1 {
					name += " " + cols[vc]
				}
			}
			k, seen := idx[name]
			if !seen {
				if len(out) >= MaxSeries {
					continue
				}
				k = len(out)
				idx[name] = k
				out = append(out, Series{Name: name})
			}
			v, _ := num(row[vc])
			out[k].T = append(out[k].T, t)
			out[k].V = append(out[k].V, v)
		}
	}
	return out, nil
}
