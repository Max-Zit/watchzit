package snmpmon

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/max-zit/watchzit/internal/snmp"
	"github.com/max-zit/watchzit/internal/store"
)

// What a device is: maker, model, serial number and firmware. The
// ENTITY-MIB (RFC 6933) has them in the row of the chassis, one row per
// member of a stack. What it does not say comes from the MIBs of the maker
// (MikroTik, Fortinet), of printers and UPSs, and from sysDescr.

var (
	entDescr       = snmp.MustOID("1.3.6.1.2.1.47.1.1.1.1.2")
	entClass       = snmp.MustOID("1.3.6.1.2.1.47.1.1.1.1.5")
	entFirmwareRev = snmp.MustOID("1.3.6.1.2.1.47.1.1.1.1.9")
	entSoftwareRev = snmp.MustOID("1.3.6.1.2.1.47.1.1.1.1.10")
	entSerial      = snmp.MustOID("1.3.6.1.2.1.47.1.1.1.1.11")
	entMfg         = snmp.MustOID("1.3.6.1.2.1.47.1.1.1.1.12")
	entModel       = snmp.MustOID("1.3.6.1.2.1.47.1.1.1.1.13")

	mtxrVersion = snmp.MustOID("1.3.6.1.4.1.14988.1.1.4.4.0") // RouterOS version
	mtxrSerial  = snmp.MustOID("1.3.6.1.4.1.14988.1.1.7.3.0")
	mtxrBoard   = snmp.MustOID("1.3.6.1.4.1.14988.1.1.7.9.0")

	fnSerial  = snmp.MustOID("1.3.6.1.4.1.12356.100.1.1.1.0")
	fgVersion = snmp.MustOID("1.3.6.1.4.1.12356.101.4.1.1.0")

	hrDeviceDescr = snmp.MustOID("1.3.6.1.2.1.25.3.2.1.3.1")
	prtSerial     = snmp.MustOID("1.3.6.1.2.1.43.5.1.1.17.1")

	upsMaker    = snmp.MustOID("1.3.6.1.2.1.33.1.1.1.0")
	upsModel    = snmp.MustOID("1.3.6.1.2.1.33.1.1.2.0")
	upsSoftware = snmp.MustOID("1.3.6.1.2.1.33.1.1.3.0")
	apcModel    = snmp.MustOID("1.3.6.1.4.1.318.1.1.1.1.1.1.0")
	apcFirmware = snmp.MustOID("1.3.6.1.4.1.318.1.1.1.1.2.1.0")
	apcSerial   = snmp.MustOID("1.3.6.1.4.1.318.1.1.1.1.2.3.0")
)

// inventoryTime is the most Inventory may take: it is worth less than what
// is read before it, and a slow agent needs minutes for a big ENTITY-MIB.
var inventoryTime = 10 * time.Second

const (
	entClassChassis = 3
	maxEntityRows   = 5000 // a big chassis has thousands of sensors and ports
)

// enterprise is the maker's number in a sysObjectID (0: none).
func enterprise(oid string) uint32 {
	o, err := snmp.ParseOID(oid)
	ent := snmp.MustOID("1.3.6.1.4.1")
	if err != nil || len(o) <= len(ent) || !o.HasPrefix(ent) {
		return 0
	}
	return o[len(ent)]
}

const (
	entFortinet = 12356
	entMikroTik = 14988
	entNetSNMP  = 8072 // the agent's software, not the maker of the device
	entWindows  = 311
)

// makerName is the usual name of a maker ("Cisco Systems, Inc." → "Cisco"),
// "" when it is not one we know.
func makerName(s string) string {
	l := strings.ToLower(s)
	for _, v := range vendors {
		rest, ok := strings.CutPrefix(l, strings.ToLower(v))
		if ok && (rest == "" || strings.ContainsRune(" ,.", rune(rest[0]))) {
			return v
		}
	}
	return ""
}

// placeholders are what devices answer when a field was never filled in.
var placeholders = map[string]bool{"n/a": true, "na": true, "none": true, "unknown": true, "not available": true, "not specified": true,
	"-": true, "0": true, "default string": true, "to be filled by o.e.m.": true, "null": true}

func invText(v snmp.Variable) string {
	if v.Kind != snmp.KindOctetString {
		return ""
	}
	s := strings.TrimSpace(strings.Trim(string(v.Bytes), "\x00"))
	if placeholders[strings.ToLower(s)] {
		return ""
	}
	return s
}

var (
	reVersion  = regexp.MustCompile(`(?i)\bversion:? v?(\d[^\s,;]*)`)
	reRevision = regexp.MustCompile(`\brevision ([A-Z]{1,2}\.\d[\w.]*)`) // ArubaOS-Switch
	reJunos    = regexp.MustCompile(`\bJUNOS (\d[^\s,;]*)`)
	reFortiOS  = regexp.MustCompile(`\bv(\d+\.\d+\.\d+)`)
)

// versionIn finds the version in a longer text ("" when there is none).
func versionIn(s string) string {
	for _, re := range []*regexp.Regexp{reVersion, reRevision, reJunos, reFortiOS} {
		if m := re.FindStringSubmatch(s); m != nil {
			return m[1]
		}
	}
	return ""
}

// firmwareOf shortens a software revision to its version where it says one.
func firmwareOf(s string) string {
	if v := versionIn(s); v != "" {
		return v
	}
	return s
}

func first(l ...string) string {
	for _, s := range l {
		if s != "" {
			return s
		}
	}
	return ""
}

// Inventory adds the maker, model, serial number and firmware to the facts.
// On an error the facts stay as they were and InventoryRead is false, so
// the ones read before are kept. Call it after everything that matters
// more: it may use what is left of the time, at most inventoryTime.
func Inventory(ctx context.Context, c *snmp.Client, f *store.Facts) error {
	ctx, cancel := context.WithTimeout(ctx, inventoryTime)
	defer cancel()
	var chassis []uint32
	rows := 0
	err := c.Walk(ctx, entClass, func(v snmp.Variable) error {
		if rows++; rows > maxEntityRows || len(chassis) >= store.MaxUnits {
			return errEnough
		}
		if len(v.OID) == len(entClass)+1 && v.Kind == snmp.KindInteger && v.Int == entClassChassis {
			chassis = append(chassis, v.OID[len(entClass)])
		}
		return nil
	})
	if err != nil && !errors.Is(err, errEnough) {
		return err
	}
	var units []store.Unit
	var maker, firmRev string
	for _, i := range chassis {
		vs, err := c.Get(ctx, entModel.Append(i), entSerial.Append(i), entSoftwareRev.Append(i), entFirmwareRev.Append(i), entMfg.Append(i), entDescr.Append(i))
		if err != nil {
			return err
		}
		u := store.Unit{Model: first(invText(vs[0]), invText(vs[5])), Serial: invText(vs[1]), Firmware: firmwareOf(invText(vs[2]))}
		maker, firmRev = first(maker, invText(vs[4])), first(firmRev, invText(vs[3]))
		if u != (store.Unit{}) {
			units = append(units, u)
		}
	}
	var main store.Unit
	if len(units) > 0 {
		main = units[0]
	}
	ent := enterprise(f.SysObjectID)
	get := func(oids ...snmp.OID) ([]string, error) {
		vs, err := c.Get(ctx, oids...)
		if err != nil {
			return nil, err
		}
		out := make([]string, len(vs))
		for i, v := range vs {
			out[i] = invText(v)
		}
		return out, nil
	}
	switch {
	case ent == entMikroTik:
		x, err := get(mtxrVersion, mtxrSerial, mtxrBoard)
		if err != nil {
			return err
		}
		board, _ := strings.CutPrefix(f.SysDescr, "RouterOS ")
		if board == f.SysDescr {
			board = ""
		}
		// the ENTITY-MIB of RouterOS describes parts, its own MIB the router
		main = store.Unit{Model: first(x[2], board, main.Model), Serial: first(x[1], main.Serial), Firmware: first(x[0], main.Firmware)}
		units = nil
	case ent == entFortinet:
		x, err := get(fgVersion, fnSerial)
		if err != nil {
			return err
		}
		main = store.Unit{Model: main.Model, Serial: first(main.Serial, x[1]), Firmware: first(main.Firmware, firmwareOf(x[0]))}
	case main.Model == "" || main.Serial == "":
		x, err := get(upsMaker, upsModel, upsSoftware, apcModel, apcFirmware, apcSerial, prtSerial, hrDeviceDescr)
		if err != nil {
			return err
		}
		maker = first(maker, x[0])
		main.Model = first(main.Model, x[1], x[3])
		main.Firmware = first(main.Firmware, x[2], x[4])
		main.Serial = first(main.Serial, x[5])
		if x[6] != "" { // a printer: the first device of the host is the printer itself
			main.Model, main.Serial = first(main.Model, x[7]), first(main.Serial, x[6])
		}
	}
	if main.Firmware == "" && ent != entNetSNMP && ent != entWindows {
		main.Firmware = first(versionIn(f.SysDescr), firmRev)
	}
	// the usual name first (the map finds pictures by it), then what the
	// device itself says; Net-SNMP is only the agent
	vendor := makerName(maker)
	if vendor == "" && ent != entNetSNMP {
		vendor = vendors[ent]
	}
	f.Vendor = first(vendor, maker, f.Vendor)
	f.Model, f.Serial, f.Firmware = main.Model, main.Serial, main.Firmware
	f.Units = nil
	if len(units) > 1 {
		f.Units = units
	}
	f.InventoryRead = true
	return nil
}
