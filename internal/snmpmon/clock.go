package snmpmon

import (
	"context"
	"encoding/binary"
	"fmt"
	"math"
	"time"

	"github.com/max-zit/watchzit/internal/snmp"
	"github.com/max-zit/watchzit/internal/store"
)

// The clock of a device: HOST-RESOURCES-MIB hrSystemDate (servers, many
// switches and routers) and CISCO-NTP-MIB (the clock as an NTP time stamp,
// stratum and whether NTP is synchronised).
var (
	hrSystemDate = snmp.MustOID("1.3.6.1.2.1.25.1.2.0")

	cntpSysLeap      = snmp.MustOID("1.3.6.1.4.1.9.9.168.1.1.1.0")
	cntpSysStratum   = snmp.MustOID("1.3.6.1.4.1.9.9.168.1.1.2.0")
	cntpSysClock     = snmp.MustOID("1.3.6.1.4.1.9.9.168.1.1.10.0")
	cntpSysSrvStatus = snmp.MustOID("1.3.6.1.4.1.9.9.168.1.1.11.0")
)

// ntpEpoch is 1900-01-01, where NTP time stamps start.
var ntpEpoch = time.Date(1900, 1, 1, 0, 0, 0, 0, time.UTC)

// NTPTime reads a 64-bit NTP time stamp (seconds and fraction since 1900).
func NTPTime(b []byte) (time.Time, bool) {
	if len(b) != 8 {
		return time.Time{}, false
	}
	sec := binary.BigEndian.Uint32(b[:4])
	frac := binary.BigEndian.Uint32(b[4:])
	if sec == 0 && frac == 0 {
		return time.Time{}, false
	}
	t := ntpEpoch.Add(time.Duration(sec) * time.Second).Add(time.Duration(uint64(frac) * uint64(time.Second) >> 32)) // #nosec G115 -- < 1 s
	if sec < 0x80000000 {
		t = t.Add(1 << 32 * time.Second) // era 1 (after 2036)
	}
	return t, true
}

// dateAndTime reads an SNMPv2-TC DateAndTime (8 or 11 octets). zone false
// means the device did not say its time zone (8 octets).
func dateAndTime(b []byte) (t time.Time, zone bool, ok bool) {
	if len(b) != 8 && len(b) != 11 {
		return time.Time{}, false, false
	}
	year := int(binary.BigEndian.Uint16(b[:2]))
	mon, day, h, m, s, ds := int(b[2]), int(b[3]), int(b[4]), int(b[5]), int(b[6]), int(b[7])
	if year < 1970 || mon < 1 || mon > 12 || day < 1 || day > 31 || h > 23 || m > 59 || s > 60 || ds > 9 {
		return time.Time{}, false, false
	}
	loc := time.UTC
	if len(b) == 11 {
		if (b[8] != '+' && b[8] != '-') || b[9] > 14 || b[10] > 59 {
			return time.Time{}, false, false
		}
		off := int(b[9])*3600 + int(b[10])*60
		if b[8] == '-' {
			off = -off
		}
		loc = time.FixedZone("", off)
	}
	return time.Date(year, time.Month(mon), day, h, m, s, ds*100_000_000, loc), len(b) == 11, true
}

// ClockReading is what the device says about its clock.
type ClockReading struct {
	Offset  time.Duration // device clock minus the console's
	Stratum int           // 0 = not reported
	Synced  string        // "", "synchronised", "not synchronised", …
	NoZone  bool          // the device did not report its time zone
}

// hasClock tells whether a device reports its clock.
func hasClock(ctx context.Context, c *snmp.Client) bool {
	vs, err := c.Get(ctx, hrSystemDate, cntpSysClock)
	return err == nil && (len(vs[0].Bytes) >= 8 || len(vs[1].Bytes) == 8)
}

// Clock reads the clock offset of a device: the reading is compared to the
// middle of the request's round trip; now is the console clock.
func Clock(ctx context.Context, c *snmp.Client, now func() time.Time) (ClockReading, error) {
	t0 := now()
	vs, err := c.Get(ctx, cntpSysClock, hrSystemDate, cntpSysStratum, cntpSysSrvStatus, cntpSysLeap)
	t1 := now()
	if err != nil {
		return ClockReading{}, err
	}
	mid := t0.Add(t1.Sub(t0) / 2)
	var r ClockReading
	if t, ok := NTPTime(vs[0].Bytes); ok {
		r.Offset = t.Sub(mid)
	} else if t, zone, ok := dateAndTime(vs[1].Bytes); ok {
		r.Offset = t.Sub(mid)
		if !zone {
			r.Offset, r.NoZone = withoutZone(r.Offset), true
		}
	} else {
		return r, errMissing
	}
	if vs[2].Exists() && vs[2].Int > 0 && vs[2].Int <= 16 {
		r.Stratum = int(vs[2].Int)
	}
	if vs[3].Exists() {
		r.Synced = map[int64]string{2: "NTP not running", 3: "not synchronised", 4: "synchronised to the local clock", 5: "synchronised to a reference clock", 6: "synchronised"}[vs[3].Int]
	} else if vs[4].Exists() && vs[4].Int == 3 {
		r.Synced = "not synchronised"
	}
	return r, nil
}

// withoutZone takes away what looks like a time zone from the offset of a
// clock that does not say its zone: a whole number of quarter hours (more
// than half an hour, within two minutes) is the zone, the rest the offset.
func withoutZone(off time.Duration) time.Duration {
	q := 15 * time.Minute
	if off.Abs() < 30*time.Minute {
		return off
	}
	rest := off - off.Round(q)
	if rest.Abs() <= 2*time.Minute {
		return rest
	}
	return off
}

// offsetText writes a clock offset with its sign: "+0.4 s", "−3 min 2 s".
func offsetText(d time.Duration) string {
	sign := "+"
	if d < 0 {
		sign = "−"
	}
	s := math.Abs(d.Seconds())
	switch {
	case s < 10:
		return fmt.Sprintf("%s%.1f s", sign, s)
	case s < 120:
		return fmt.Sprintf("%s%.0f s", sign, s)
	case s < 7200:
		return fmt.Sprintf("%s%d min %d s", sign, int(s)/60, int(s)%60)
	}
	return fmt.Sprintf("%s%.1f h", sign, s/3600)
}

// OffsetText writes a clock offset for check texts.
func OffsetText(d time.Duration) string { return offsetText(d) }

// switchingDiscover adds the clock, spanning tree, port security and
// wireless controller checks of devices that report them.
func switchingDiscover(ctx context.Context, c *snmp.Client, props []Proposal) []Proposal {
	if hasClock(ctx, c) {
		props = append(props, Proposal{Check: store.CheckInput{Type: store.CheckSNMPClock}, Default: true, Group: "system", Detail: "HOST-RESOURCES-MIB / CISCO-NTP-MIB"})
	}
	if hasSTP(ctx, c) {
		props = append(props, Proposal{Check: store.CheckInput{Type: store.CheckSNMPSTP}, Default: true, Group: "switching", Detail: "BRIDGE-MIB"})
	}
	if src := hasPortSecurity(ctx, c); src != "" {
		props = append(props, Proposal{Check: store.CheckInput{Type: store.CheckSNMPPortSec}, Default: true, Group: "switching",
			Detail: map[string]string{PortSecCisco: "CISCO-PORT-SECURITY-MIB", PortSecHP: "HP-ICF-GENERIC-RPTR"}[src]})
	}
	if hasWLC(ctx, c) {
		props = append(props, Proposal{Check: store.CheckInput{Type: store.CheckSNMPWLC}, Default: true, Group: "wireless", Detail: "AIRESPACE-WIRELESS-MIB"})
	}
	return props
}
