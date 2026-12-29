package snmpmon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"

	"github.com/max-zit/watchzit/internal/snmp"
	"github.com/max-zit/watchzit/internal/store"
)

// Port security over SNMP: Cisco CISCO-PORT-SECURITY-MIB (status, MAC
// limit, violations, last violating MAC) and HP / Aruba ArubaOS-Switch
// HP-ICF-GENERIC-RPTR (learn mode, address limit, intrusion flag and the
// intruder log).
var (
	cpsIfPortSecurityEnable = snmp.MustOID("1.3.6.1.4.1.9.9.315.1.2.1.1.1")
	cpsIfPortSecurityStatus = snmp.MustOID("1.3.6.1.4.1.9.9.315.1.2.1.1.2") // 1 secureup, 2 securedown, 3 shutdown
	cpsIfMaxSecureMacAddr   = snmp.MustOID("1.3.6.1.4.1.9.9.315.1.2.1.1.3")
	cpsIfCurrentSecureMacs  = snmp.MustOID("1.3.6.1.4.1.9.9.315.1.2.1.1.4")
	cpsIfViolationAction    = snmp.MustOID("1.3.6.1.4.1.9.9.315.1.2.1.1.8") // 1 shutdown, 2 dropNotify, 3 drop
	cpsIfViolationCount     = snmp.MustOID("1.3.6.1.4.1.9.9.315.1.2.1.1.9")
	cpsIfSecureLastMac      = snmp.MustOID("1.3.6.1.4.1.9.9.315.1.2.1.1.10")

	hpSecPtLearnMode     = snmp.MustOID("1.3.6.1.4.1.11.2.14.2.10.3.1.4") // .group.port; 1 = continuous (no port security)
	hpSecPtAlarmEnable   = snmp.MustOID("1.3.6.1.4.1.11.2.14.2.10.3.1.6") // 3 = send trap and disable the port
	hpSecPtIntrusionFlag = snmp.MustOID("1.3.6.1.4.1.11.2.14.2.10.3.1.7") // 1 intrusion
	hpSecPtAddressLimit2 = snmp.MustOID("1.3.6.1.4.1.11.2.14.2.10.3.1.8")
	hubIntruderPort      = snmp.MustOID("1.3.6.1.4.1.11.2.14.2.10.2.1.3") // .index; 0 = unused
	hubIntruderAddress   = snmp.MustOID("1.3.6.1.4.1.11.2.14.2.10.2.1.4")
)

// PortSecSource names the MIB a device's port security came from.
const (
	PortSecCisco = "cisco"
	PortSecHP    = "arubaos-switch"
)

// hasPortSecurity tells which port security MIB a device answers.
func hasPortSecurity(ctx context.Context, c *snmp.Client) string {
	switch {
	case anyUnder(ctx, c, cpsIfPortSecurityEnable):
		return PortSecCisco
	case anyUnder(ctx, c, hpSecPtLearnMode):
		return PortSecHP
	}
	return ""
}

// PortSecurity reads the ports that have port security on.
func PortSecurity(ctx context.Context, c *snmp.Client) (string, []store.PortSecurity, error) {
	ps, err := ciscoPortSecurity(ctx, c)
	if err != nil {
		return "", nil, err
	}
	if ps != nil {
		return PortSecCisco, ps, nil
	}
	ps, err = hpPortSecurity(ctx, c)
	if err != nil {
		return "", nil, err
	}
	if ps != nil {
		return PortSecHP, ps, nil
	}
	return "", nil, errMissing
}

// ciscoPortSecurity returns nil when the device has no such table.
func ciscoPortSecurity(ctx context.Context, c *snmp.Client) ([]store.PortSecurity, error) {
	t, rows, err := table(ctx, c, cpsIfPortSecurityEnable, cpsIfPortSecurityStatus, cpsIfMaxSecureMacAddr, cpsIfCurrentSecureMacs,
		cpsIfViolationAction, cpsIfViolationCount, cpsIfSecureLastMac)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	names := ifNames(ctx, c)
	out := []store.PortSecurity{}
	get := func(col snmp.OID, i int) snmp.Variable { return t[col.String()][i] }
	for _, i := range rows {
		if get(cpsIfPortSecurityEnable, i).Int != 1 {
			continue
		}
		p := store.PortSecurity{IfIndex: i, Port: names[i], MaxMACs: whole(get(cpsIfMaxSecureMacAddr, i)), CurMACs: whole(get(cpsIfCurrentSecureMacs, i)),
			Violations: int64(get(cpsIfViolationCount, i).Uint), // #nosec G115 -- a Counter32
			Action:     map[int64]string{1: "shutdown", 2: "restrict", 3: "protect"}[get(cpsIfViolationAction, i).Int]}
		if p.Port == "" {
			p.Port = "if" + strconv.Itoa(i)
		}
		if b := get(cpsIfSecureLastMac, i).Bytes; len(b) == 6 && string(b) != "\x00\x00\x00\x00\x00\x00" {
			p.LastMAC = net.HardwareAddr(b).String()
		}
		switch get(cpsIfPortSecurityStatus, i).Int {
		case 1:
			p.Status = store.PortSecure
		case 3:
			p.Status = store.PortSecShutdown
		default:
			p.Status = store.PortSecDown
		}
		out = append(out, p)
	}
	return out, nil
}

// hpPortSecurity returns nil when the device has no such table.
func hpPortSecurity(ctx context.Context, c *snmp.Client) ([]store.PortSecurity, error) {
	type row struct{ learn, alarm, intrusion, limit int }
	rows := map[int]*row{}
	var order []int
	for _, col := range []snmp.OID{hpSecPtLearnMode, hpSecPtAlarmEnable, hpSecPtIntrusionFlag, hpSecPtAddressLimit2} {
		err := c.Walk(ctx, col, func(v snmp.Variable) error {
			if len(v.OID) != len(col)+2 {
				return nil
			}
			port := arc(v.OID[len(col)+1])
			r := rows[port]
			if r == nil {
				r = &row{}
				rows[port] = r
				order = append(order, port)
			}
			switch {
			case col.Compare(hpSecPtLearnMode) == 0:
				r.learn = whole(v)
			case col.Compare(hpSecPtAlarmEnable) == 0:
				r.alarm = whole(v)
			case col.Compare(hpSecPtIntrusionFlag) == 0:
				r.intrusion = whole(v)
			default:
				r.limit = whole(v)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	if len(rows) == 0 {
		return nil, nil
	}
	// intruder log: count per port and the last address
	// (a part that was not read must not look like an empty log or ports
	// without a state: the next run would find "new" violations)
	logPort, err := walkLast(ctx, c, hubIntruderPort)
	if err != nil {
		return nil, err
	}
	logAddr, err := walkLast(ctx, c, hubIntruderAddress)
	if err != nil {
		return nil, err
	}
	count := map[int]int64{}
	last := map[int]string{}
	maxIdx := map[int]int{}
	for idx, v := range logPort {
		port := whole(v)
		if port <= 0 {
			continue
		}
		count[port]++
		if b := logAddr[idx].Bytes; len(b) == 6 && idx >= maxIdx[port] {
			maxIdx[port], last[port] = idx, net.HardwareAddr(b).String()
		}
	}
	names := ifNames(ctx, c)
	status, err := operStatus(ctx, c)
	if err != nil {
		return nil, err
	}
	out := []store.PortSecurity{}
	for _, port := range order {
		r := rows[port]
		if r.learn == 0 || r.learn == 1 {
			continue // learn continuous: port security is off
		}
		p := store.PortSecurity{IfIndex: port, Port: names[port], MaxMACs: r.limit, Violations: count[port], LastMAC: last[port],
			Action: map[int]string{1: "none", 2: "notify", 3: "shutdown"}[r.alarm]}
		if p.Port == "" {
			p.Port = strconv.Itoa(port)
		}
		up, known := status[port]
		switch {
		case r.intrusion == 1 && r.alarm == 3 && known && !up:
			p.Status = store.PortSecShutdown
		case r.intrusion == 1:
			p.Status = store.PortSecViolation
		case known && !up:
			p.Status = store.PortSecDown
		default:
			p.Status = store.PortSecure
		}
		out = append(out, p)
	}
	return out, nil
}

// ifNames maps ifIndex to the interface name (ifName, else ifDescr).
func ifNames(ctx context.Context, c *snmp.Client) map[int]string {
	out := map[int]string{}
	for _, col := range []snmp.OID{ifDescr, ifName} {
		m, _ := walkLast(ctx, c, col)
		for i, v := range m {
			if s := str(v); s != "" {
				out[i] = s
			}
		}
	}
	return out
}

// operStatus maps ifIndex to whether the link is up.
func operStatus(ctx context.Context, c *snmp.Client) (map[int]bool, error) {
	out := map[int]bool{}
	m, err := walkLast(ctx, c, ifOperStatus)
	if err != nil {
		return nil, err
	}
	for i, v := range m {
		out[i] = v.Int == 1
	}
	return out, nil
}

// PortSecSummary sums up port security rows for a check: the counts and
// the text; new violations are counted by the poller.
func PortSecSummary(ps []store.PortSecurity) (shutdown, secure int, text string) {
	violating := 0
	for _, p := range ps {
		switch p.Status {
		case store.PortSecShutdown:
			shutdown++
		case store.PortSecViolation, store.PortSecUnauth:
			violating++
		}
	}
	secure = len(ps)
	text = fmt.Sprintf("%d ports with port security", secure)
	if secure == 1 {
		text = "1 port with port security"
	}
	if shutdown > 0 {
		text += fmt.Sprintf(", %d shut down", shutdown)
	}
	if violating > 0 {
		text += fmt.Sprintf(", %d with a violation", violating)
	}
	return shutdown, secure, text
}

// pollPortSec reads port security for a check: down while a port is shut.
func pollPortSec(ctx context.Context, c *snmp.Client, r *Reading) error {
	src, ps, err := PortSecurity(ctx, c)
	if err != nil {
		return err
	}
	shutdown, secure, text := PortSecSummary(ps)
	r.Gauges["ports_shutdown"] = float64(shutdown)
	r.Gauges["secure_ports"] = float64(secure)
	r.PortSec, r.PortSecSource = ps, src
	r.Up, r.Text = shutdown == 0, text
	return nil
}

// anyUnder tells whether a device has any value under root.
func anyUnder(ctx context.Context, c *snmp.Client, root snmp.OID) bool {
	found := false
	err := c.Walk(ctx, root, func(snmp.Variable) error {
		found = true
		return errEnough
	})
	return found && (err == nil || errors.Is(err, errEnough))
}
