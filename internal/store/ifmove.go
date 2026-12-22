package store

import (
	"context"
	"encoding/json"
	"strconv"

	"github.com/jackc/pgx/v5"
)

// Devices renumber their interfaces (a restart, a new card, a stack member
// that is gone). The stored interface table still has the old numbers then:
// it tells an interface that moved from one that was only renamed.

// IfNamed tells whether an interface check knows the name of its interface
// ("if3" was filled in for one without a name).
func (p *CheckParams) IfNamed() bool {
	return p.IfName != "" && p.IfName != "if"+strconv.Itoa(p.IfIndex)
}

// IsCalled tells whether name is the saved name of an interface.
func (i *Interface) IsCalled(name string) bool {
	return CleanIfName(i.Label()) == name || CleanIfName(i.Descr) == name
}

// knownElsewhere tells whether the interface table has the name at another
// index and not at this one.
func knownElsewhere(ifs []Interface, name string, index int) bool {
	other := false
	for i := range ifs {
		if CleanIfName(ifs[i].Label()) != name {
			continue
		}
		if ifs[i].Index == index {
			return false
		}
		other = true
	}
	return other
}

// renamedInPlace tells whether the interface at an index only got a name that
// another one had before (a person moved the name): it still has the MAC
// address it had there, and the one that had the name has another.
func renamedInPlace(old []Interface, name string, index int, mac string) bool {
	same := false
	for i := range old {
		x := &old[i]
		if mac == "" || NormalizeMAC(x.MAC) != NormalizeMAC(mac) {
			continue
		}
		if x.Index == index {
			same = true
		} else if CleanIfName(x.Label()) == name {
			return false
		}
	}
	return same
}

// InterfaceTaken tells whether the interface of a check is gone and another
// one took its index: at, the name the device has at the index now, was
// known at a different one before, and mac, its MAC address ("" when not
// known), does not say that it is the same port. It is remembered with the check until
// its interface is found again (SetCheckIndex). A name not known before
// is the same interface renamed.
func (s *Store) InterfaceTaken(ctx context.Context, id int64, name, at, mac string) (bool, error) {
	c, err := s.CheckByID(ctx, id)
	if err != nil {
		return false, err
	}
	if c.Type != CheckSNMPIf || c.Params.IfName != name || !c.Params.IfNamed() || at == "" {
		return false, nil
	}
	if c.Params.IfGone {
		return true, nil
	}
	ifs, err := s.Interfaces(ctx, c.DeviceID)
	if err != nil || !knownElsewhere(ifs, at, c.Params.IfIndex) || renamedInPlace(ifs, at, c.Params.IfIndex, mac) {
		return false, err
	}
	_, err = s.db.Exec(ctx, markGoneSQL, []int64{id}, name)
	return err == nil, err
}

const markGoneSQL = `UPDATE checks SET params=jsonb_set(params, '{if_gone}', 'true') WHERE id = ANY($1) AND ($2='' OR params->>'if_name'=$2)`

// markTaken does what InterfaceTaken does for all interface checks of a
// device when its table is replaced: afterwards the old numbers are lost.
func markTaken(ctx context.Context, tx pgx.Tx, deviceID int64, old, now []Interface) error {
	taken := map[int]*Interface{}
	for i := range now {
		if n := CleanIfName(now[i].Label()); n != "" && knownElsewhere(old, n, now[i].Index) && !renamedInPlace(old, n, now[i].Index, now[i].MAC) {
			taken[now[i].Index] = &now[i]
		}
	}
	if len(taken) == 0 {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT id, params FROM checks WHERE device_id=$1 AND type=$2 ORDER BY id FOR UPDATE`, deviceID, CheckSNMPIf)
	if err != nil {
		return err
	}
	var gone []int64
	var id int64
	var raw []byte
	_, err = pgx.ForEachRow(rows, []any{&id, &raw}, func() error {
		var p CheckParams
		if err := json.Unmarshal(raw, &p); err != nil {
			return err
		}
		if i := taken[p.IfIndex]; i != nil && p.IfNamed() && !i.IsCalled(p.IfName) {
			gone = append(gone, id)
		}
		return nil
	})
	if err != nil || len(gone) == 0 {
		return err
	}
	_, err = tx.Exec(ctx, markGoneSQL, gone, "")
	return err
}

// moveLinks lets the links of the saved maps follow the interfaces of a
// device that have another index in its new table. A link is only moved from
// the index the name had in the old table; one a person set to another port
// stays.
func moveLinks(ctx context.Context, tx pgx.Tx, deviceID int64, old, now []Interface) error {
	before, after := indexByName(old), indexByName(now)
	for i := range now { // a name a person gave to another port moves no cable
		if n := CleanIfName(now[i].Label()); renamedInPlace(old, n, now[i].Index, now[i].MAC) {
			delete(after, n)
		}
	}
	var from, to []int
	for name, i := range before {
		if j := after[name]; i > 0 && j > 0 && i != j {
			from, to = append(from, i), append(to, j)
		}
	}
	if len(from) == 0 {
		return nil
	}
	// the maps first, as saving a map does
	if _, err := tx.Exec(ctx, `SELECT 1 FROM maps WHERE id IN (SELECT map_id FROM map_nodes WHERE device_id=$1) ORDER BY id FOR UPDATE`, deviceID); err != nil {
		return err
	}
	for _, q := range []string{
		`UPDATE map_links l SET a_if=m.t FROM map_nodes n, unnest($2::int[], $3::int[]) AS m(f, t) WHERE n.id=l.a_node AND n.device_id=$1 AND l.a_if=m.f`,
		`UPDATE map_links l SET b_if=m.t FROM map_nodes n, unnest($2::int[], $3::int[]) AS m(f, t) WHERE n.id=l.b_node AND n.device_id=$1 AND l.b_if=m.f`,
	} {
		if _, err := tx.Exec(ctx, q, deviceID, from, to); err != nil {
			return err
		}
	}
	return nil
}

// indexByName maps the names of interfaces to their index (0: more than one
// interface has the name).
func indexByName(ifs []Interface) map[string]int {
	out := map[string]int{}
	for i := range ifs {
		name := CleanIfName(ifs[i].Label())
		if name == "" {
			continue
		}
		if _, ok := out[name]; ok {
			out[name] = 0
			continue
		}
		out[name] = ifs[i].Index
	}
	return out
}
