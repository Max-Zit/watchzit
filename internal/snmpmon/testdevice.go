package snmpmon

import "github.com/max-zit/watchzit/internal/snmp"

// LoadTestDevice fills a test agent with a small router: two interfaces
// (ether1 up, ether2 without link), a processor, memory and a disk. Tests
// of the poller and the console use it.
func LoadTestDevice(a *snmp.TestAgent) {
	str := func(o snmp.OID, s string) { a.Set(snmp.Variable{OID: o, Kind: snmp.KindOctetString, Bytes: []byte(s)}) }
	num := func(o snmp.OID, k snmp.Kind, v uint64) { a.Set(snmp.Variable{OID: o, Kind: k, Uint: v}) }
	integer := func(o snmp.OID, v int64) { a.Set(snmp.Variable{OID: o, Kind: snmp.KindInteger, Int: v}) }
	str(sysDescr, "RouterOS test")
	a.Set(snmp.Variable{OID: sysObjectID, Kind: snmp.KindOID, Obj: snmp.MustOID("1.3.6.1.4.1.14988.1")})
	num(sysUpTime, snmp.KindTimeTicks, 360000)
	str(sysName, "test-router")
	str(sysLocation, "Lab")
	for i, name := range []string{"ether1", "ether2"} {
		idx := uint32(i + 1)
		SetTestInterface(a, idx, name)
		integer(ifOperStatus.Append(idx), int64(i+1)) // ether1 up, ether2 down
	}
	str(ifAlias.Append(1), "uplink")
	integer(hrProcLoad.Append(1), 12)
	for _, s := range []struct {
		idx              uint32
		typ              snmp.OID
		descr            string
		units, size, use uint64
	}{{65536, hrStorageRAM, "main memory", 1024, 262144, 131072}, {131072, hrStorageFixedDisk, "system disk", 4096, 25000, 5000}} {
		a.Set(snmp.Variable{OID: hrStorageType.Append(s.idx), Kind: snmp.KindOID, Obj: s.typ})
		str(hrStorageDescr.Append(s.idx), s.descr)
		integer(hrStorageUnits.Append(s.idx), int64(s.units)) // #nosec G115 -- small test values
		integer(hrStorageSize.Append(s.idx), int64(s.size))   // #nosec G115 -- small test values
		integer(hrStorageUsed.Append(s.idx), int64(s.use))    // #nosec G115 -- small test values
	}
}

// SetTestInterface puts an interface (up, no traffic yet) at an index of a
// test device; an empty name removes the one there.
func SetTestInterface(a *snmp.TestAgent, idx uint32, name string) {
	for _, v := range []snmp.Variable{
		{OID: ifDescr, Kind: snmp.KindOctetString, Bytes: []byte(name)},
		{OID: ifName, Kind: snmp.KindOctetString, Bytes: []byte(name)},
		{OID: ifType, Kind: snmp.KindInteger, Int: 6},
		{OID: ifHighSpeed, Kind: snmp.KindGauge32, Uint: 1000},
		{OID: ifAdminStatus, Kind: snmp.KindInteger, Int: 1},
		{OID: ifOperStatus, Kind: snmp.KindInteger, Int: 1},
		{OID: ifHCInOctets, Kind: snmp.KindCounter64},
		{OID: ifHCOutOctets, Kind: snmp.KindCounter64},
		{OID: ifInErrors, Kind: snmp.KindCounter32},
		{OID: ifOutErrors, Kind: snmp.KindCounter32},
	} {
		v.OID = v.OID.Append(idx)
		if name == "" {
			a.Delete(v.OID)
			continue
		}
		a.Set(v)
	}
}

// SetTestTraffic sets the octet counters of a test interface.
func SetTestTraffic(a *snmp.TestAgent, idx uint32, in, out uint64) {
	a.Set(snmp.Variable{OID: ifHCInOctets.Append(idx), Kind: snmp.KindCounter64, Uint: in})
	a.Set(snmp.Variable{OID: ifHCOutOctets.Append(idx), Kind: snmp.KindCounter64, Uint: out})
}

// SetTestErrors sets the error counters of a test interface.
func SetTestErrors(a *snmp.TestAgent, idx uint32, in, out uint64) {
	a.Set(snmp.Variable{OID: ifInErrors.Append(idx), Kind: snmp.KindCounter32, Uint: in})
	a.Set(snmp.Variable{OID: ifOutErrors.Append(idx), Kind: snmp.KindCounter32, Uint: out})
}

// MoveTestDisk gives the disk of a test device another row.
func MoveTestDisk(a *snmp.TestAgent, from, to uint32) {
	for _, v := range []snmp.Variable{
		{OID: hrStorageType, Kind: snmp.KindOID, Obj: hrStorageFixedDisk},
		{OID: hrStorageDescr, Kind: snmp.KindOctetString, Bytes: []byte("system disk")},
		{OID: hrStorageUnits, Kind: snmp.KindInteger, Int: 4096},
		{OID: hrStorageSize, Kind: snmp.KindInteger, Int: 25000},
		{OID: hrStorageUsed, Kind: snmp.KindInteger, Int: 5000},
	} {
		col := v.OID
		a.Delete(col.Append(from))
		v.OID = col.Append(to)
		a.Set(v)
	}
	a.Set(snmp.Variable{OID: hrStorageDescr.Append(from), Kind: snmp.KindOctetString, Bytes: []byte("other")})
}

// SetTestMAC sets the MAC address of a test interface.
func SetTestMAC(a *snmp.TestAgent, idx uint32, last byte) {
	a.Set(snmp.Variable{OID: ifPhysAddress.Append(idx), Kind: snmp.KindOctetString, Bytes: []byte{2, 0, 0, 0, 0, last}})
}
