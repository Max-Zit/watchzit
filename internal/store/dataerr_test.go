package store

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

// TestIsDataErr: a value the driver cannot send is refused data like one the
// database refuses; a lost connection is not.
func TestIsDataErr(t *testing.T) {
	var q pgx.ExtendedQueryBuilder
	tooLarge := q.Build(pgtype.NewMap(), &pgconn.StatementDescription{ParamOIDs: []uint32{pgtype.Int4OID}}, []any{1 << 40})
	for _, c := range []struct {
		err  error
		want bool
	}{
		{tooLarge, true},
		{fmt.Errorf("saving: %w", tooLarge), true},
		{&pgconn.PgError{Code: "22003"}, true},
		{&pgconn.PgError{Code: "23514"}, true},
		{&pgconn.PgError{Code: "57P01"}, false}, // the database stops
		{&pgconn.PgError{Code: "40P01"}, false},
		{&pgconn.PgError{}, false},
		{context.DeadlineExceeded, false},
		{errors.New("conn closed"), false},
		{nil, false},
	} {
		if got := isDataErr(c.err); got != c.want {
			t.Errorf("%v: %v", c.err, got)
		}
	}
}
