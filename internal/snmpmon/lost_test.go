package snmpmon

import (
	"bytes"
	"context"
	"math"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/snmp"
	"github.com/max-zit/watchzit/internal/store"
)

// lossy passes requests on to an agent, but loses those that hold skip.
func lossy(t *testing.T, to netip.AddrPort, skip []byte) netip.AddrPort {
	t.Helper()
	in, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	out, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(to))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = in.Close(); _ = out.Close() })
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := in.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			if bytes.Contains(buf[:n], skip) {
				continue
			}
			_, _ = out.Write(buf[:n])
			if n, err = out.Read(buf); err != nil {
				return
			}
			_, _ = in.WriteToUDPAddrPort(buf[:n], from)
		}
	}()
	return in.LocalAddr().(*net.UDPAddr).AddrPort()
}

// TestSTPLostAnswer: the answer about the kind of spanning tree is lost: an
// error of this run, not one tree instead of those of the VLANs.
func TestSTPLostAnswer(t *testing.T) {
	a, err := snmp.NewTestAgent("pub")
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	a.Set(snmp.Variable{OID: dot1dStpDesignatedRoot, Kind: snmp.KindOctetString, Bytes: []byte{0x80, 0, 0, 0x11, 0x22, 0x33, 0x44, 0x55}})
	a.Set(snmp.Variable{OID: dot1dStpRootCost, Kind: snmp.KindGauge32, Uint: math.MaxUint32})
	dial := func(to netip.AddrPort) *snmp.Client {
		c, err := snmp.Dial(to, snmp.Config{Version: 2, Community: "pub", Timeout: 200 * time.Millisecond})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	ts, err := STP(context.Background(), dial(a.Addr()))
	if err != nil || len(ts) != 1 || ts[0].RootCost != math.MaxInt32 {
		t.Fatalf("%+v %v", ts, err)
	}
	// 1.3.6.1.4.1.9.9.82.1.6.1.0 as it is sent
	ts, err = STP(context.Background(), dial(lossy(t, a.Addr(), []byte{0x2b, 6, 1, 4, 1, 9, 9, 82, 1, 6, 1, 0})))
	if err == nil {
		t.Fatalf("no error, %+v", ts)
	}
}

// TestCPUWithoutNumbers: a processor that answers no number is not counted
// as idle.
func TestCPUWithoutNumbers(t *testing.T) {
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
	a.Set(snmp.Variable{OID: hrProcLoad.Append(1), Kind: snmp.KindOctetString, Bytes: []byte("nan")})
	if r, err := Poll(context.Background(), c, &store.Check{Type: store.CheckSNMPCPU}); err == nil {
		t.Errorf("nan alone: %+v", r)
	}
	a.Set(snmp.Variable{OID: hrProcLoad.Append(2), Kind: snmp.KindInteger, Int: 40})
	if r, err := Poll(context.Background(), c, &store.Check{Type: store.CheckSNMPCPU}); err != nil || r.Gauges["cpu_pct"] != 40 {
		t.Errorf("nan and 40: %+v %v", r, err)
	}
}
