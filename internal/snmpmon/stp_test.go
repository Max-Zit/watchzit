package snmpmon

import (
	"fmt"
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

// Root bridges of PVST+ trees are compared VLAN by VLAN, and only for
// VLANs read in both runs: a tree that failed to read or came back is no
// root change.
func TestRootChanges(t *testing.T) {
	const a, b = "32768/00:11:22:33:44:55", "4096/00:aa:bb:cc:dd:ee"
	trees := func(roots map[int]string) []store.STPTree {
		var ts []store.STPTree
		for v, r := range roots {
			ts = append(ts, store.STPTree{VLAN: v, RootID: r})
		}
		return ts
	}
	all := rootKey(trees(map[int]string{1: a, 10: a, 20: b}))
	for _, c := range []struct {
		name  string
		prev  string
		ts    []store.STPTree
		want  bool
		vlans string
	}{
		{"first run", "", trees(map[int]string{1: a}), false, "[]"},
		{"same", all, trees(map[int]string{1: a, 10: a, 20: b}), false, "[]"},
		{"VLAN 10 not read", all, trees(map[int]string{1: a, 20: b}), false, "[]"},
		{"VLAN 30 appears", all, trees(map[int]string{1: a, 10: a, 20: b, 30: b}), false, "[]"},
		{"VLAN 10 back with the same root", rootKey(trees(map[int]string{1: a, 20: b})), trees(map[int]string{1: a, 10: a, 20: b}), false, "[]"},
		{"VLAN 20 changed, 10 missing", all, trees(map[int]string{1: a, 20: a}), true, "[20]"},
		{"two changed", all, trees(map[int]string{1: b, 10: b, 20: b}), true, "[1 10]"},
		{"older hash form", "#0badf00d", trees(map[int]string{1: b}), false, "[]"},
		{"cut-off key", all[:12], trees(map[int]string{1: b, 10: b}), true, "[1]"},
		{"one tree changed", a, []store.STPTree{{RootID: b}}, true, "[]"},
		{"VLAN trees → one tree (VLAN list failed)", all, []store.STPTree{{RootID: b}}, false, "[]"},
		{"one tree → VLAN trees", a, trees(map[int]string{1: b}), false, "[]"},
	} {
		got, vlans := rootChanges(c.prev, c.ts)
		if got != c.want || fmt.Sprint(vlans) != c.vlans {
			t.Errorf("%s: %v %v, want %v %s", c.name, got, vlans, c.want, c.vlans)
		}
	}
	if len(rootKey(trees(map[int]string{4094: a}))) != len("#4094=")+8 {
		t.Fatal(rootKey(trees(map[int]string{4094: a})))
	}
}
