package store

import (
	"context"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Unit is one member of a stack of switches.
type Unit struct {
	Model    string `json:"model,omitempty"`
	Serial   string `json:"serial,omitempty"`
	Firmware string `json:"firmware,omitempty"`
}

// MaxUnits is how many members of a stack are kept.
const MaxUnits = 16

const maxInvText = 100

// DeviceText makes text a device sent safe to store and pass on: valid
// UTF-8 on one line, without control and invisible formatting characters,
// at most max characters.
func DeviceText(s string, max int) string {
	if len(s) > 4*max+1000 { // no need to look at more
		s = s[:4*max+1000]
	}
	s = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' '
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r), r == unicode.ReplacementChar:
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > max {
		s = strings.TrimSpace(string(r[:max]))
	}
	return s
}

func (f *Facts) cleanInventory() {
	for _, p := range []*string{&f.Vendor, &f.Model, &f.Serial, &f.Firmware} {
		*p = DeviceText(*p, maxInvText)
	}
	if len(f.Units) > MaxUnits {
		f.Units = f.Units[:MaxUnits]
	}
	units := make([]Unit, 0, len(f.Units))
	for _, u := range f.Units {
		units = append(units, Unit{DeviceText(u.Model, maxInvText), DeviceText(u.Serial, maxInvText), DeviceText(u.Firmware, maxInvText)})
	}
	f.Units = units
}

// Supply is a printer supply: its level in percent (nil: the printer does
// not say) as the last check read it.
type Supply struct {
	Name    string
	Level   *int
	Text    string
	Checked *time.Time
}

// Inventory is what a device is, from SNMP or from its agent.
type Inventory struct {
	Vendor, Model, Serial, Firmware string
	Units                           []Unit
	Read                            *time.Time // when SNMP read it (nil: from the agent, or never)
	Supplies                        []Supply
	Changed                         time.Time // see migration 053
}

var reLevel = regexp.MustCompile(`^(\d{1,3})%$`)

// Inventories returns the inventory of devices by their id.
func (s *Store) Inventories(ctx context.Context, ids []int64) (map[int64]*Inventory, error) {
	rows, err := s.db.Query(ctx, `SELECT id, changed_at, facts, COALESCE(agent_inventory->>'vendor',''), COALESCE(agent_inventory->>'model',''), COALESCE(agent_inventory->>'serial','')
		FROM devices WHERE id = ANY($1)`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]*Inventory{}
	for rows.Next() {
		var id int64
		var raw []byte
		var f, agent Facts
		x := &Inventory{}
		if err := rows.Scan(&id, &x.Changed, &raw, &agent.Vendor, &agent.Model, &agent.Serial); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(raw, &f)
		if f.Model == "" && f.Serial == "" && agent.Model+agent.Serial != "" {
			// a computer with the agent: its firmware tables say more
			f.Vendor, f.Model, f.Serial = agent.Vendor, agent.Model, agent.Serial
		} else if f.InventoryRead {
			at := f.inventoryAt()
			x.Read = &at
		}
		f.cleanInventory()
		x.Vendor, x.Model, x.Serial, x.Firmware, x.Units = f.Vendor, f.Model, f.Serial, f.Firmware, f.Units
		out[id] = x
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sup, err := s.db.Query(ctx, `SELECT device_id, name, last_text, last_run FROM checks WHERE type=$2 AND NOT paused AND device_id = ANY($1) ORDER BY device_id, id`, ids, CheckSNMPSupply)
	if err != nil {
		return nil, err
	}
	defer sup.Close()
	for sup.Next() {
		var id int64
		var x Supply
		if err := sup.Scan(&id, &x.Name, &x.Text, &x.Checked); err != nil {
			return nil, err
		}
		x.Name, x.Text = DeviceText(x.Name, maxInvText), DeviceText(x.Text, maxInvText)
		// the texts of pollSupply; anything else is a failed reading
		if m := reLevel.FindStringSubmatch(x.Text); m != nil {
			n, _ := strconv.Atoi(m[1])
			x.Level = &n
		} else if x.Text == "empty" {
			x.Level = new(int)
		}
		if d := out[id]; d != nil {
			d.Supplies = append(d.Supplies, x)
		}
	}
	return out, sup.Err()
}

// DBTime is the clock of the database, which also stamps the changes.
func (s *Store) DBTime(ctx context.Context) (time.Time, error) {
	var t time.Time
	err := s.db.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&t)
	return t, err
}

// DevicesPage lists devices in the order of their ids: up to limit of them
// after the id after, more telling whether others follow. An id never
// changes and new devices get higher ones, so paging neither skips nor
// repeats a device whatever changes meanwhile. since: only devices whose
// description changed then or later.
func (s *Store) DevicesPage(ctx context.Context, f DeviceFilter, after int64, since *time.Time, limit int) (ds []*Device, more bool, err error) {
	rows, err := s.db.Query(ctx, `SELECT `+deviceCols+` FROM devices d LEFT JOIN device_groups g ON g.id=d.group_id
		WHERE `+deviceFilterSQL+` AND d.id > $5 AND ($6::timestamptz IS NULL OR d.changed_at >= $6)
		ORDER BY d.id LIMIT $7`, likeText(f.Query), f.GroupID, f.Status, f.SNMPOnly, after, since, limit+1)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, false, err
		}
		ds = append(ds, d)
	}
	if len(ds) > limit {
		ds, more = ds[:limit], true
	}
	return ds, more, rows.Err()
}
