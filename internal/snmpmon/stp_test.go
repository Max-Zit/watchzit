package snmpmon

import (
	"testing"

	"github.com/max-zit/watchzit/internal/store"
)

// The topology change sum of PVST+ trees names the VLANs it covers, so a
// VLAN that failed to read (or came back) is not counted as a burst of
// changes.
func TestTreeSet(t *testing.T) {
	one := []store.STPTree{{TopChanges: 5}}
	all := []store.STPTree{{VLAN: 20}, {VLAN: 1}, {VLAN: 10}}
	missing := []store.STPTree{{VLAN: 1}, {VLAN: 20}}
	if treeSet(one) != "" {
		t.Fatalf("single tree: %q", treeSet(one))
	}
	if treeSet(all) != "1,10,20" {
		t.Fatalf("all: %q", treeSet(all))
	}
	if treeSet(missing) == treeSet(all) {
		t.Fatal("a missing VLAN tree gives the same set")
	}
}
