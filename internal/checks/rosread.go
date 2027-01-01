package checks

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
)

// The tables of a router are read row by row, and of each row only the
// wanted values are kept: what a device sends must not decide how much
// memory it takes.

// maxRouterRows ends a table: the rest of a longer one is not read.
const maxRouterRows = 50000

var errRouterAnswer = errors.New("the router's answer is not the expected JSON")

// rosTable calls row for each row of a table with the values of keys. The
// map is used again for the next row.
type rosTable struct {
	keys []string
	row  func(map[string]any)
}

// rosRows is the table as rows of their own in to.
func rosRows(to *[]map[string]any, keys ...string) rosTable {
	return rosTable{keys, func(m map[string]any) { *to = append(*to, maps.Clone(m)) }}
}

// rosRow is a single object, of which only the values of keys are kept.
type rosRow struct {
	keys []string
	m    map[string]any
}

// rosDecode reads an answer into v: a rosTable, a *rosRow or anything JSON
// can be read into.
func rosDecode(ctx context.Context, d *json.Decoder, v any) error {
	switch v := v.(type) {
	case rosTable:
		return v.read(ctx, d)
	case *rosRow:
		v.m = map[string]any{}
		tok, err := d.Token()
		if err != nil {
			return err
		}
		if tok != json.Delim('{') {
			return errRouterAnswer
		}
		return readValues(ctx, d, v.keys, v.m)
	}
	return d.Decode(v)
}

func (t rosTable) read(ctx context.Context, d *json.Decoder) error {
	tok, err := d.Token()
	if err != nil {
		return err
	}
	if tok == nil { // null: no rows
		return nil
	}
	if tok != json.Delim('[') {
		return errRouterAnswer
	}
	m := map[string]any{}
	for n := 0; n < maxRouterRows && d.More(); n++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		if tok, err = d.Token(); err != nil {
			return err
		}
		if tok != json.Delim('{') {
			return errRouterAnswer
		}
		clear(m)
		if err := readValues(ctx, d, t.keys, m); err != nil {
			return err
		}
		t.row(m)
	}
	if d.More() {
		return nil // the rest is left unread
	}
	_, err = d.Token() // the end, or what broke the answer off
	return err
}

// readValues reads an object whose "{" was read, keeping the values of keys.
func readValues(ctx context.Context, d *json.Decoder, keys []string, m map[string]any) error {
	for n := 1; d.More(); n++ {
		if n%1000 == 0 && ctx.Err() != nil {
			return ctx.Err()
		}
		tok, err := d.Token()
		if err != nil {
			return err
		}
		var raw json.RawMessage
		if err := d.Decode(&raw); err != nil {
			return err
		}
		k, _ := tok.(string)
		if len(raw) == 0 || raw[0] == '{' || raw[0] == '[' || !slices.Contains(keys, k) {
			continue
		}
		var x any
		if err := json.Unmarshal(raw, &x); err != nil {
			return err
		}
		m[k] = x
	}
	_, err := d.Token()
	return err
}
