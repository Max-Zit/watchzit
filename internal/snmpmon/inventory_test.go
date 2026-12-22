package snmpmon

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/snmp"
	"github.com/max-zit/watchzit/internal/store"
)

type mibText map[string]string

// readInventory runs Inventory against an agent with these answers.
func readInventory(t *testing.T, version int, objectID, descr string, classes map[uint32]int64, texts mibText) store.Facts {
	t.Helper()
	a, err := snmp.NewTestAgent("pub")
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	a.Set(snmp.Variable{OID: sysDescr, Kind: snmp.KindOctetString, Bytes: []byte(descr)})
	a.Set(snmp.Variable{OID: sysObjectID, Kind: snmp.KindOID, Obj: snmp.MustOID(objectID)})
	for i, c := range classes {
		a.Set(snmp.Variable{OID: entClass.Append(i), Kind: snmp.KindInteger, Int: c})
	}
	for o, s := range texts {
		a.Set(snmp.Variable{OID: snmp.MustOID(o), Kind: snmp.KindOctetString, Bytes: []byte(s)})
	}
	c, err := snmp.Dial(a.Addr(), snmp.Config{Version: version, Community: "pub"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	f, err := Facts(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	if err := Inventory(context.Background(), c, &f); err != nil {
		t.Fatal(err)
	}
	if !f.InventoryRead {
		t.Fatal("not marked as read")
	}
	return f
}

func ent(o snmp.OID, i uint32) string { return o.Append(i).String() }

// TestInventory: answers as real devices give them, over v2c and v1 (where
// one missing value fails a whole request).
func TestInventory(t *testing.T) {
	const v = "1.3.6.1.4.1."
	for _, x := range []struct {
		name, objectID, descr string
		classes               map[uint32]int64
		texts                 mibText
		want                  store.Facts
	}{
		{"Cisco stack", v + "9.1.1208", "Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E3, RELEASE SOFTWARE (fc3)\r\nTechnical Support",
			map[uint32]int64{1: 11, 1001: 3, 1002: 6, 2001: 3, 2004: 10},
			mibText{ent(entMfg, 1001): "Cisco Systems, Inc.", ent(entModel, 1001): "WS-C2960X-48TS-L", ent(entSerial, 1001): "FOC1111A1AA", ent(entSoftwareRev, 1001): "15.2(7)E3",
				ent(entModel, 2001): "WS-C2960X-24TS-L", ent(entSerial, 2001): "FOC2222B2BB", ent(entSoftwareRev, 2001): "15.2(7)E3", ent(entModel, 1002): "PSU"},
			store.Facts{Vendor: "Cisco", Model: "WS-C2960X-48TS-L", Serial: "FOC1111A1AA", Firmware: "15.2(7)E3",
				Units: []store.Unit{{Model: "WS-C2960X-48TS-L", Serial: "FOC1111A1AA", Firmware: "15.2(7)E3"}, {Model: "WS-C2960X-24TS-L", Serial: "FOC2222B2BB", Firmware: "15.2(7)E3"}}}},
		{"Cisco, firmware only in sysDescr", v + "9.1.2494", "Cisco IOS Software [Fuji], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 16.9.4, RELEASE SOFTWARE (fc2)",
			map[uint32]int64{1: 3}, mibText{ent(entModel, 1): "C9300-24T", ent(entSerial, 1): "FCW1", ent(entFirmwareRev, 1): "16.12.2r"},
			store.Facts{Vendor: "Cisco", Model: "C9300-24T", Serial: "FCW1", Firmware: "16.9.4"}},
		{"FortiGate", v + "12356.101.1.641", "", map[uint32]int64{1: 3},
			mibText{ent(entMfg, 1): "Fortinet", ent(entModel, 1): "FGT_60F", ent(entSerial, 1): "FGT60FTK00000001", ent(entSoftwareRev, 1): "FortiGate-60F v7.2.5,build1517,230606 (GA.F)"},
			store.Facts{Vendor: "Fortinet", Model: "FGT_60F", Serial: "FGT60FTK00000001", Firmware: "7.2.5"}},
		{"FortiGate without the ENTITY-MIB", v + "12356.101.1.1", "fw", nil,
			mibText{fnSerial.String(): "FGVM010000000001", fgVersion.String(): "v7.4.1,build2463,230830 (GA.F)"},
			store.Facts{Vendor: "Fortinet", Serial: "FGVM010000000001", Firmware: "7.4.1"}},
		{"MikroTik", v + "14988.1", "RouterOS RB750Gr3", nil, mibText{mtxrVersion.String(): "7.16.1", mtxrSerial.String(): "HC10000AAAA"},
			store.Facts{Vendor: "MikroTik", Model: "RB750Gr3", Serial: "HC10000AAAA", Firmware: "7.16.1"}},
		{"ArubaOS-Switch", v + "11.2.3.7.11.181.1", "Aruba JL259A 2930F-24G-4SFP+ Switch, revision WC.16.10.0009, ROM WC.16.01.0006", map[uint32]int64{1: 3},
			mibText{ent(entMfg, 1): "HP", ent(entModel, 1): "JL259A", ent(entSerial, 1): "CN00000001"},
			store.Facts{Vendor: "HP", Model: "JL259A", Serial: "CN00000001", Firmware: "WC.16.10.0009"}},
		{"printer", v + "11.2.3.9.1", "HP ETHERNET MULTI-ENVIRONMENT", nil, mibText{hrDeviceDescr.String(): "HP LaserJet M402dn", prtSerial.String(): "PHB0000001\x00"},
			store.Facts{Vendor: "HP", Model: "HP LaserJet M402dn", Serial: "PHB0000001"}},
		{"UPS", v + "534.1", "UPS card", nil, mibText{upsMaker.String(): "EATON", upsModel.String(): "9PX 3000i", upsSoftware.String(): "02.14.0026"},
			store.Facts{Vendor: "Eaton", Model: "9PX 3000i", Firmware: "02.14.0026"}},
		{"Linux, no maker", v + "8072.3.2.10", "Linux nas 5.10.0 #1 SMP version 9.9", nil, mibText{ent(entSerial, 1): "x"}, store.Facts{Vendor: "Net-SNMP"}},
		{"unknown maker, fields never filled in", v + "99999.1", "", map[uint32]int64{7: 3},
			mibText{ent(entMfg, 7): "Acme Networks", ent(entModel, 7): "N/A", ent(entDescr, 7): "Edge 5", ent(entSerial, 7): "Default string"},
			store.Facts{Vendor: "Acme Networks", Model: "Edge 5"}},
	} {
		for _, ver := range []int{2, 1} {
			f := readInventory(t, ver, x.objectID, x.descr, x.classes, x.texts)
			got := store.Facts{Vendor: f.Vendor, Model: f.Model, Serial: f.Serial, Firmware: f.Firmware, Units: f.Units}
			if !reflect.DeepEqual(got, x.want) {
				t.Errorf("%s (v%d):\n got %+v\nwant %+v", x.name, ver, got, x.want)
			}
		}
	}
}

// slowAgent passes packets on to an agent, but answers questions about the
// ENTITY-MIB only after a while.
func slowAgent(t *testing.T, to netip.AddrPort, wait time.Duration) netip.AddrPort {
	t.Helper()
	front, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = front.Close() })
	entity := []byte{0x2b, 6, 1, 2, 1, 47}
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := front.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			q := append([]byte(nil), buf[:n]...)
			go func() {
				if bytes.Contains(q, entity) {
					time.Sleep(wait)
				}
				back, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(to))
				if err != nil {
					return
				}
				defer back.Close()
				_ = back.SetReadDeadline(time.Now().Add(5 * time.Second))
				a := make([]byte, 65536)
				if _, err = back.Write(q); err == nil {
					if n, err = back.Read(a); err == nil {
						_, _ = front.WriteToUDPAddrPort(a[:n], from)
					}
				}
			}()
		}
	}()
	return front.LocalAddr().(*net.UDPAddr).AddrPort()
}

// TestInventorySlowAgent: a device that needs long for its ENTITY-MIB costs
// neither the storage nor the interfaces, and no more than the limit.
func TestInventorySlowAgent(t *testing.T) {
	old := inventoryTime
	inventoryTime = 700 * time.Millisecond
	defer func() { inventoryTime = old }()
	a, err := snmp.NewTestAgent("pub")
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	LoadTestDevice(a)
	for i := range uint32(2000) {
		a.Set(snmp.Variable{OID: entClass.Append(i + 1), Kind: snmp.KindInteger, Int: 10})
	}
	c, err := snmp.Dial(slowAgent(t, a.Addr(), 200*time.Millisecond), snmp.Config{Version: 2, Community: "pub"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	f, ifs, props, err := Discover(ctx, c)
	if err != nil || len(ifs) != 2 || f.InventoryRead || f.Vendor != "MikroTik" {
		t.Fatalf("%v, %d interfaces, %+v", err, len(ifs), f)
	}
	storage := 0
	for _, p := range props {
		if p.Check.Type == store.CheckSNMPStor {
			storage++
		}
	}
	if storage != 2 {
		t.Fatalf("%d storages", storage)
	}
	if d := time.Since(start); d > 4*time.Second {
		t.Fatalf("took %s", d)
	}
}
