package snmpmon

import (
	"context"
	"testing"

	"github.com/max-zit/watchzit/internal/snmp"
)

// lldpRemChassisId is a MAC only for subtype 4 (macAddress); a 6-byte
// local name or address must not show up as one.
func TestLLDPChassisSubtype(t *testing.T) {
	a, err := snmp.NewTestAgent("pub")
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	c, err := snmp.Dial(a.Addr(), snmp.Config{Version: 2, Community: "pub"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	row := func(port uint32, sub int64, id []byte, name string) {
		a.Set(snmp.Variable{OID: lldpRemChassisSub.Append(0, port, 1), Kind: snmp.KindInteger, Int: sub})
		a.Set(snmp.Variable{OID: lldpRemChassis.Append(0, port, 1), Kind: snmp.KindOctetString, Bytes: id})
		if name != "" {
			a.Set(snmp.Variable{OID: lldpRemSysName.Append(0, port, 1), Kind: snmp.KindOctetString, Bytes: []byte(name)})
		}
	}
	row(1, 4, []byte{0x4c, 0x5e, 0x0c, 0, 0, 1}, "sw1")
	row(2, 7, []byte("sw-lab"), "")                               // local: 6 printable bytes
	row(3, 5, []byte{1, 10, 0, 0, 9}, "")                         // network address, IPv4
	row(4, 1, []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06}, "core") // binary component id
	ns, err := Neighbours(context.Background(), c, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(ns) != 4 {
		t.Fatalf("%+v", ns)
	}
	want := []struct{ mac, name string }{
		{"4c:5e:0c:00:00:01", "sw1"},
		{"", "sw-lab"},
		{"", "10.0.0.9"},
		{"", "core"},
	}
	for i, w := range want {
		if ns[i].MAC != w.mac || ns[i].Name != w.name {
			t.Errorf("row %d: MAC %q name %q, want %q %q", i+1, ns[i].MAC, ns[i].Name, w.mac, w.name)
		}
	}
	if s := chassisText(1, []byte{1, 2, 0xff}); s != "0102ff" {
		t.Fatalf("hex: %q", s)
	}
}
