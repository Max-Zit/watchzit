package datasource

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestSecretStaysAtTheSource: whatever the query is, the sign-in goes only
// to the address the administrator entered.
func TestSecretStaysAtTheSource(t *testing.T) {
	got := ""
	other := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = r.Header.Get("Authorization") + r.URL.String() }))
	defer other.Close()
	own := ""
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		own = r.URL.String()
		if r.URL.Path == "/away" {
			http.Redirect(w, r, other.URL, http.StatusFound)
			return
		}
		_, _ = io.WriteString(w, `[[1793268000,5]]`)
	}))
	defer src.Close()
	ctx, host := context.Background(), strings.TrimPrefix(other.URL, "http://")
	for _, c := range []Config{{Kind: JSON, Address: src.URL, Secret: "MARKER"}, {Kind: JSON, Address: src.URL, User: "u", Secret: "MARKER"}} {
		for _, q := range []string{"&@" + host + "/x", "?@" + host, "//" + host + "/x", "@" + host + "/x", "/away", "&.example.com/x", "/\\@" + host} {
			_, _ = Query(ctx, c, Request{Query: q, From: from, To: to})
			if got != "" {
				t.Errorf("query %q: the other host got %q", q, got)
				got = ""
			}
		}
	}
	for _, c := range []struct{ address, path, want string }{
		{"https://a.example", "/x?y=1", "https://a.example/x?y=1"},
		{" https://a.example/api/ ", "/x", "https://a.example/api/x"},
		{"https://a.example", "?from=1", "https://a.example?from=1"},
		{"https://a.example/q?key=1", "&from=1", "https://a.example/q?key=1&from=1"},
		{"https://u:p@a.example:8443", "/x", "https://u:p@a.example:8443/x"},
		{"https://a.example", "&@b.example/x", ""},
		{"https://a.example", ".b.example/x", ""},
		{"https://a.example", ":8443/x", ""},
		{"https://u@a.example", "&@b.example/x", ""},
		{"https://", "/b.example/x", ""},
		{"ftp://a.example", "/x", ""},
		{"a.example", "/x", ""},
		{"https://a.example", "/%zz", ""},
	} {
		got, err := sourceURL(c.address, c.path)
		if got != c.want || (err == nil) != (c.want != "") {
			t.Errorf("%q + %q: %q, %v", c.address, c.path, got, err)
		}
	}
	// addresses with a query of their own stay as they were
	if _, err := Query(ctx, Config{Kind: JSON, Address: src.URL + "/q?key=1"}, Request{From: from, To: to}); err != nil || !strings.HasPrefix(own, "/q?key=1&from=") {
		t.Errorf("%q %v", own, err)
	}
}

// answer runs a query against a source that answers body.
func answer(t *testing.T, kind, query, body string) ([]Series, error) {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body) }))
	defer s.Close()
	return Query(context.Background(), Config{Kind: kind, Address: s.URL}, Request{Query: query, From: from, To: to, Points: 60})
}

// TestStrangeAnswers: errors in an answer are errors, rows that are not what
// they should be are left out, and "NaN" is no value.
func TestStrangeAnswers(t *testing.T) {
	for _, c := range []struct{ kind, query, body, err string }{
		{Prometheus, " ", `{"status":"success"}`, "the query is empty"},
		{Prometheus, "up", `{"status":"error","error":"too many samples"}`, "too many samples"},
		{Prometheus, "up", `x`, "not Prometheus JSON"},
		{InfluxDB, "q", `{"error":"no database"}`, "no database"},
		{InfluxDB, "q", `{"results":[{"error":"bad query"}]}`, "bad query"},
		{InfluxDB, "q", `x`, "not InfluxDB JSON"},
		{JSON, "", `"x"`, "not JSON time series"},
		{JSON, "", strings.Repeat(" ", MaxBody+1), "too large"},
	} {
		if ss, err := answer(t, c.kind, c.query, c.body); err == nil || !strings.Contains(err.Error(), c.err) {
			t.Errorf("%s %.40s: %v %v, want %q", c.kind, c.body, ss, err, c.err)
		}
	}
	for _, c := range []struct {
		kind, body string
		times      int // in the only series
		values     int // of them with a value
	}{
		{Prometheus, `{"status":"success","data":{"result":[{"values":[[null,"1"],["x","1"],[1793268000,"NaN"],[1793268060,"+Inf"],[1793268120,"4"]]}]}}`, 3, 1},
		{InfluxDB, `{"results":[{"series":[{"columns":["mean"],"values":[[1]]},{"columns":["time","mean"],"values":[[1793268000],[null,3],[1793268060,4]]}]}]}`, 1, 1},
		{JSON, `[[1793268000],[null,1],[1793268060,"nan"],[1793268120,2]]`, 2, 1},
	} {
		ss, err := answer(t, c.kind, "q", c.body)
		if err != nil || len(ss) != 1 || len(ss[0].T) != c.times {
			t.Errorf("%s: %+v %v", c.kind, ss, err)
			continue
		}
		n := 0
		for _, v := range ss[0].V {
			if v != nil {
				n++
			}
		}
		if n != c.values {
			t.Errorf("%s: %d values, want %d", c.kind, n, c.values)
		}
	}
	// no more series than a graph shows
	var b strings.Builder
	for i := range MaxSeries + 5 {
		b.WriteString(`,"s` + strconv.Itoa(i) + `":[[1793268000,1]]`)
	}
	if ss, err := answer(t, JSON, "", "{"+b.String()[1:]+"}"); err != nil || len(ss) != MaxSeries {
		t.Errorf("%d series, %v", len(ss), err)
	}
}

// TestThinKeepsGaps: a stretch without rows makes no point, one with empty
// rows a point without a value; few points stay as they are.
func TestThinKeepsGaps(t *testing.T) {
	s := Series{Name: "x"}
	for i := range 100 {
		if i >= 40 && i < 60 {
			continue
		}
		v := float64(i)
		s.T = append(s.T, int64(i))
		if i < 80 {
			s.V = append(s.V, &v)
		} else {
			s.V = append(s.V, nil)
		}
	}
	out := thin(s, 10)
	if len(out.T) != 8 || *out.V[0] != 4.5 || out.V[7] != nil {
		t.Fatalf("%+v", out)
	}
	for _, n := range []int{0, 9, 80, 1000} {
		if out := thin(s, n); len(out.T) != 80 {
			t.Errorf("%d points wanted: %d", n, len(out.T))
		}
	}
}

func TestUnixOf(t *testing.T) {
	for _, c := range []struct {
		in   any
		want int64
		ok   bool
	}{
		{"2026-10-29T10:00:00Z", 1793268000, true}, {"2026-10-29 10:00:00", 1793268000, true}, {[]byte("2026-10-29"), 1793232000, true},
		{"1793268000", 1793268000, true}, {1793268000000.0, 1793268000, true}, {nil, 0, false}, {"soon", 0, false}, {"NaN", 0, false}, {struct{}{}, 0, false},
	} {
		if got, ok := unixOf(c.in); got != c.want || ok != c.ok {
			t.Errorf("%v: %d %v", c.in, got, ok)
		}
	}
}

// manyRows is a result with n rows.
type manyRows struct {
	i, n int
	text string
}

func (r *manyRows) Columns() []string { return []string{"time", "value"} }
func (r *manyRows) Close() error      { return nil }
func (r *manyRows) Next(dest []driver.Value) error {
	if r.i++; r.i > r.n {
		return io.EOF
	}
	dest[0], dest[1] = int64(1793268000+r.i), int64(1)
	if r.text != "" {
		dest[1] = r.text
	}
	return nil
}

type rowsConn struct {
	recConn
	n    int
	text string
}

func (c *rowsConn) QueryContext(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
	return &manyRows{n: c.n, text: c.text}, nil
}

type rowsDriver struct {
	n    int
	text string
}

func (d *rowsDriver) Connect(context.Context) (driver.Conn, error) {
	return &rowsConn{recConn{d: &recDriver{}}, d.n, d.text}, nil
}
func (d *rowsDriver) Driver() driver.Driver { return nil }

// TestSQLLimits: the number of rows and series one query may bring back.
func TestSQLLimits(t *testing.T) {
	old := openDB
	defer func() { openDB = old }()
	for n, ok := range map[int]bool{MaxRows: true, MaxRows + 1: false} {
		openDB = func(Config) (*sql.DB, error) { return sql.OpenDB(&rowsDriver{n: n}), nil }
		_, err := Query(context.Background(), Config{Kind: MySQL, Address: "db"}, Request{Query: "SELECT 1", From: from, To: to})
		if (err == nil) != ok {
			t.Errorf("%d rows: %v", n, err)
		}
	}
	// long texts reach the limit of bytes long before that of rows
	openDB = func(Config) (*sql.DB, error) {
		return sql.OpenDB(&rowsDriver{n: 1000, text: strings.Repeat("x", 64<<10)}), nil
	}
	if _, err := Query(context.Background(), Config{Kind: MySQL, Address: "db"}, Request{Query: "SELECT 1", From: from, To: to}); err == nil || !strings.Contains(err.Error(), "MB") {
		t.Errorf("64 MB of text: %v", err)
	}
	var table [][]any
	for i := range MaxSeries + 5 {
		table = append(table, []any{from, "s" + strconv.Itoa(i), 1.0}, []any{from.Add(time.Minute), "s0", 2.0}, []any{"no time", "s0", 3.0})
	}
	ss, err := tableSeries([]string{"time", "metric", "v"}, table)
	if err != nil || len(ss) != MaxSeries || len(ss[0].T) != MaxSeries+6 {
		t.Errorf("%d series, %v", len(ss), err)
	}
	// a column of nothing but NULL is no name for the series
	ss, err = tableSeries([]string{"a", "b", "ts"}, [][]any{{nil, 1.0, from}, {nil, 2.0, from.Add(time.Minute)}})
	if err != nil || len(ss) != 2 || ss[1].Name != "b" || *ss[1].V[1] != 2 {
		t.Errorf("NULL column: %+v %v", ss, err)
	}
	if _, err := tableSeries([]string{"time", "a"}, [][]any{{from, "x"}}); err == nil {
		t.Error("no numeric column accepted")
	}
	if _, err := tableSeries([]string{"a"}, [][]any{{1.0}}); err == nil || !strings.Contains(err.Error(), "time column") {
		t.Errorf("no time column: %v", err)
	}
	for _, a := range []string{"", "  "} {
		if _, err := openSQL(Config{Kind: Postgres, Address: a}); err == nil {
			t.Errorf("address %q accepted", a)
		}
	}
	for in, want := range map[string]string{"db": "db:5432", "db:6000": "db:6000", "::1": "[::1]:5432", "[::1]": "[::1]:5432", "[::1]:6000": "[::1]:6000"} {
		if got := hostPort(in, "5432"); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
}
