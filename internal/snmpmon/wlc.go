package snmpmon

import (
	"context"
	"fmt"
	"math"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/max-zit/watchzit/internal/snmp"
	"github.com/max-zit/watchzit/internal/store"
)

// Access points of a Cisco wireless controller: AIRESPACE-WIRELESS-MIB
// (AireOS, and the AP list of the Catalyst 9800) with the radios' channels
// and clients; CISCO-LWAPP-AP-MIB names and client counts where the first
// one is not offered. A controller only lists the access points joined to
// it: one that leaves the list is down (the store keeps it).
var (
	bsnAPName            = snmp.MustOID("1.3.6.1.4.1.14179.2.2.1.1.3") // .mac(6)
	bsnAPOperationStatus = snmp.MustOID("1.3.6.1.4.1.14179.2.2.1.1.6") // 1 associated, 2 disassociating, 3 downloading
	bsnAPModel           = snmp.MustOID("1.3.6.1.4.1.14179.2.2.1.1.16")
	bsnApIPAddress       = snmp.MustOID("1.3.6.1.4.1.14179.2.2.1.1.19")
	bsnAPIfPhyChannel    = snmp.MustOID("1.3.6.1.4.1.14179.2.2.2.1.4")  // .mac(6).slot
	bsnApIfNoOfUsers     = snmp.MustOID("1.3.6.1.4.1.14179.2.2.2.1.15") // clients per radio

	cLApName              = snmp.MustOID("1.3.6.1.4.1.9.9.513.1.1.1.1.5") // .mac(6)
	cLApActiveClientCount = snmp.MustOID("1.3.6.1.4.1.9.9.513.1.1.1.1.72")
)

// hasWLC tells whether a device is a wireless controller with APs.
func hasWLC(ctx context.Context, c *snmp.Client) bool {
	return anyUnder(ctx, c, bsnAPName) || anyUnder(ctx, c, cLApName)
}

// macIndex reads a MAC address from the 6 arcs after root (and the rest).
func macIndex(o, root snmp.OID) (string, snmp.OID, bool) {
	if len(o) < len(root)+6 {
		return "", nil, false
	}
	b := make([]byte, 6)
	for i := range 6 {
		a := o[len(root)+i]
		if a > 255 {
			return "", nil, false
		}
		b[i] = byte(a)
	}
	return net.HardwareAddr(b).String(), o[len(root)+6:], true
}

// WirelessAPs reads the access points of a controller.
func WirelessAPs(ctx context.Context, c *snmp.Client) ([]store.WirelessAP, error) {
	aps := map[string]*store.WirelessAP{}
	var order []string
	ap := func(mac string) *store.WirelessAP {
		a := aps[mac]
		if a == nil {
			a = &store.WirelessAP{MAC: mac, Up: true}
			aps[mac] = a
			order = append(order, mac)
		}
		return a
	}
	walk := func(root snmp.OID, fn func(a *store.WirelessAP, rest snmp.OID, v snmp.Variable)) error {
		return walkMax(ctx, c, root, func(v snmp.Variable) {
			if mac, rest, ok := macIndex(v.OID, root); ok {
				fn(ap(mac), rest, v)
			}
		})
	}
	if err := walk(bsnAPName, func(a *store.WirelessAP, _ snmp.OID, v snmp.Variable) { a.Name = cleanLabel(str(v)) }); err != nil {
		return nil, err
	}
	if len(aps) > 0 {
		// without these the counts would be wrong
		if err := walk(bsnAPOperationStatus, func(a *store.WirelessAP, _ snmp.OID, v snmp.Variable) { a.Up = v.Int == 1 || v.Int == 3 }); err != nil {
			return nil, err
		}
		_ = walk(bsnAPModel, func(a *store.WirelessAP, _ snmp.OID, v snmp.Variable) { a.Model = cleanLabel(str(v)) })
		_ = walk(bsnApIPAddress, func(a *store.WirelessAP, _ snmp.OID, v snmp.Variable) {
			if ip, ok := netip.AddrFromSlice(v.Bytes); ok && len(v.Bytes) == 4 && !ip.IsUnspecified() {
				a.Address = ip.String()
			}
		})
		channels := map[string][]int{}
		_ = walk(bsnAPIfPhyChannel, func(a *store.WirelessAP, _ snmp.OID, v snmp.Variable) {
			if ch := whole(v); ch > 0 && ch < 250 {
				channels[a.MAC] = append(channels[a.MAC], ch)
			}
		})
		if err := walk(bsnApIfNoOfUsers, func(a *store.WirelessAP, _ snmp.OID, v snmp.Variable) {
			a.Clients = min(a.Clients+max(whole(v), 0), math.MaxInt32)
		}); err != nil {
			return nil, err
		}
		for mac, chs := range channels {
			aps[mac].Channels = channelList(chs)
		}
	} else {
		if err := walk(cLApName, func(a *store.WirelessAP, _ snmp.OID, v snmp.Variable) { a.Name = cleanLabel(str(v)) }); err != nil {
			return nil, err
		}
		if err := walk(cLApActiveClientCount, func(a *store.WirelessAP, _ snmp.OID, v snmp.Variable) { a.Clients = whole(v) }); err != nil {
			return nil, err
		}
	}
	if len(aps) == 0 {
		return nil, errMissing
	}
	out := make([]store.WirelessAP, 0, len(order))
	for _, mac := range order {
		if a := aps[mac]; a.Name != "" {
			out = append(out, *a)
		}
	}
	return out, nil
}

// channelList writes radio channels: "1, 36".
func channelList(chs []int) string {
	sort.Ints(chs)
	var parts []string
	for i, ch := range chs {
		if i > 0 && chs[i-1] == ch {
			continue
		}
		parts = append(parts, strconv.Itoa(ch))
	}
	return strings.Join(parts, ", ")
}

// APSummary writes the counts of access points for a check text.
func APSummary(up, down, clients int) string {
	s := fmt.Sprintf("%d access points up", up)
	if up == 1 {
		s = "1 access point up"
	}
	if down > 0 {
		s += fmt.Sprintf(", %d down", down)
	}
	return s + fmt.Sprintf(", %d clients", clients)
}

// pollWLC reads the access points of a controller for a check; the poller
// adds the ones the controller no longer lists.
func pollWLC(ctx context.Context, c *snmp.Client, r *Reading) error {
	aps, err := WirelessAPs(ctx, c)
	if err != nil {
		return err
	}
	r.APs = aps
	r.Up = true
	return nil
}
