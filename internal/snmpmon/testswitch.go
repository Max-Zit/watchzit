package snmpmon

import (
	"time"

	"github.com/max-zit/watchzit/internal/snmp"
)

// LoadTestSwitch adds to a test device (LoadTestDevice) what a Cisco
// switch with a wireless controller reports: spanning tree (ether1 the
// root port, ether2 alternate, i.e. blocked), port security on ether2
// (shut down after 3 violations), two access points and its clock (5 s
// ahead, in a time zone of +01:00). Tests of the poller and the console
// use it.
func LoadTestSwitch(a *snmp.TestAgent) {
	integer := func(o snmp.OID, v int64) { a.Set(snmp.Variable{OID: o, Kind: snmp.KindInteger, Int: v}) }
	octets := func(o snmp.OID, b []byte) { a.Set(snmp.Variable{OID: o, Kind: snmp.KindOctetString, Bytes: b}) }
	own := []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x8c}
	octets(dot1dBaseBridgeAddress, own)
	integer(dot1dStpPriority, 32768)
	a.Set(snmp.Variable{OID: dot1dStpTimeSinceChange, Kind: snmp.KindTimeTicks, Uint: 6000})
	a.Set(snmp.Variable{OID: dot1dStpTopChanges, Kind: snmp.KindCounter32, Uint: 7})
	SetTestRoot(a, 0x10, []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55})
	integer(dot1dStpRootCost, 4)
	integer(dot1dStpRootPort, 1)
	integer(dot1dStpVersion, 2)
	other := append([]byte{0x80, 0x00}, 0x00, 0x11, 0x22, 0x33, 0x44, 0x66)
	for port, row := range map[uint32]struct {
		state int64
		desig []byte
		dport []byte
	}{1: {5, append([]byte{0x10, 0x00}, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55), []byte{0x80, 0x05}}, 2: {2, other, []byte{0x80, 0x07}}} {
		integer(dot1dBasePortIfIndex.Append(port), int64(port))
		integer(dot1dStpPortState.Append(port), row.state)
		integer(dot1dStpPortEnable.Append(port), 1)
		octets(dot1dStpPortDesigBridge.Append(port), row.desig)
		octets(dot1dStpPortDesigPort.Append(port), row.dport)
	}
	// port security on ether2
	integer(cpsIfPortSecurityEnable.Append(1), 2)
	integer(cpsIfPortSecurityEnable.Append(2), 1)
	integer(cpsIfPortSecurityStatus.Append(2), 3)
	integer(cpsIfMaxSecureMacAddr.Append(2), 1)
	integer(cpsIfCurrentSecureMacs.Append(2), 1)
	integer(cpsIfViolationAction.Append(2), 1)
	SetTestViolations(a, 3)
	octets(cpsIfSecureLastMac.Append(2), []byte{0xde, 0xad, 0xbe, 0xef, 0x00, 0x01})
	// two access points
	for i, ap := range []struct {
		name, model string
		ip          []byte
		users       int64
	}{{"ap-hall", "C9120AXI", []byte{10, 0, 5, 11}, 7}, {"ap-office", "C9130AXI", []byte{10, 0, 5, 12}, 3}} {
		mac := []uint32{0x00, 0x3a, 0x7d, 0x00, 0x00, uint32(i + 1)}
		octets(bsnAPName.Append(mac...), []byte(ap.name))
		integer(bsnAPOperationStatus.Append(mac...), 1)
		octets(bsnAPModel.Append(mac...), []byte(ap.model))
		a.Set(snmp.Variable{OID: bsnApIPAddress.Append(mac...), Kind: snmp.KindIPAddress, Bytes: ap.ip})
		integer(bsnAPIfPhyChannel.Append(append(mac, 0)...), 1)
		integer(bsnAPIfPhyChannel.Append(append(mac, 1)...), 36)
		a.Set(snmp.Variable{OID: bsnApIfNoOfUsers.Append(append(mac, 0)...), Kind: snmp.KindCounter32, Uint: uint64(ap.users)}) // #nosec G115 -- small test values
	}
	SetTestClock(a, 5*time.Second)
}

// SetTestRoot names the root bridge of the test switch.
func SetTestRoot(a *snmp.TestAgent, prio byte, mac []byte) {
	a.Set(snmp.Variable{OID: dot1dStpDesignatedRoot, Kind: snmp.KindOctetString, Bytes: append([]byte{prio, 0x00}, mac...)})
}

// SetTestViolations sets the violation counter of ether2.
func SetTestViolations(a *snmp.TestAgent, n uint64) {
	a.Set(snmp.Variable{OID: cpsIfViolationCount.Append(2), Kind: snmp.KindCounter32, Uint: n})
}

// RemoveTestAP takes the second access point off the controller.
func RemoveTestAP(a *snmp.TestAgent) {
	mac := []uint32{0x00, 0x3a, 0x7d, 0x00, 0x00, 2}
	for _, col := range []snmp.OID{bsnAPName, bsnAPOperationStatus, bsnAPModel, bsnApIPAddress} {
		a.Delete(col.Append(mac...))
	}
}

// SetTestClock sets hrSystemDate to now plus ahead, in +01:00.
func SetTestClock(a *snmp.TestAgent, ahead time.Duration) {
	t := time.Now().Add(ahead).In(time.FixedZone("", 3600))
	b := []byte{byte(t.Year() >> 8), byte(t.Year()), byte(t.Month()), byte(t.Day()), byte(t.Hour()), byte(t.Minute()), byte(t.Second()), byte(t.Nanosecond() / 100_000_000), '+', 1, 0} // #nosec G115 -- small values of a test capture
	a.Set(snmp.Variable{OID: hrSystemDate, Kind: snmp.KindOctetString, Bytes: b})
}
