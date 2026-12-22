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

// isCalled tells whether name is the saved name of an interface.
func (i *Interface) isCalled(name string) bool {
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

// InterfaceTaken tells whether the interface of a check is gone and another
// one took its index: at, the name the device has at the index now, was
// known at a different one before. It is remembered with the check until
// its interface is found again (SetCheckInterface). A name not known before
// is the same interface renamed.
func (s *Store) InterfaceTaken(ctx context.Context, id int64, name, at string) (bool, error) {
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
	if err != nil || !knownElsewhere(ifs, at, c.Params.IfIndex) {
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
		if n := CleanIfName(now[i].Label()); n != "" && knownElsewhere(old, n, now[i].Index) {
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
		if i := taken[p.IfIndex]; i != nil && p.IfNamed() && !i.isCalled(p.IfName) {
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
