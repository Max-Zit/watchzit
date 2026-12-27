package store

import (
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/hypervisor"
)

// TestOneOfEach: two checks of one cluster give its machines once, those of
// other hosts stay apart.
func TestOneOfEach(t *testing.T) {
	now := time.Now()
	type hosts = []hypervisor.Host
	vm := func(id, name string, ips ...string) hypervisor.VM {
		return hypervisor.VM{ID: id, Name: name, Host: "pve1", State: "running", IPs: ips}
	}
	inv := func(dev int64, age time.Duration, kind string, hs hosts, vms ...hypervisor.VM) *HVInventory {
		return &HVInventory{DeviceID: dev, At: now.Add(-age), Inventory: hypervisor.Inventory{Kind: kind, Hosts: hs, VMs: vms}}
	}
	two := hosts{{Name: "pve1", Address: "10.0.0.1"}, {Name: "pve2", Address: "10.0.0.2"}}
	noAddr := hosts{{Name: "pve2"}, {Name: "pve1"}}

	out := oneOfEach([]*HVInventory{inv(1, time.Minute, "proxmox", two, vm("100", "web", "10.0.0.50")), inv(2, 0, "proxmox", noAddr, vm("100", "web"), vm("101", "new"))})
	if len(out) != 1 || out[0].DeviceID != 2 || len(out[0].devices) != 2 || len(out[0].VMs) != 2 || len(out[0].VMs[0].IPs) != 1 {
		t.Fatalf("one cluster: %+v", out)
	}
	for name, pair := range map[string][2]*HVInventory{
		"another address":    {inv(1, 0, "proxmox", hosts{{Name: "pve", Address: "10.1.0.1"}}, vm("100", "web")), inv(2, 0, "proxmox", hosts{{Name: "pve", Address: "10.2.0.1"}}, vm("100", "web"))},
		"no machine common":  {inv(1, 0, "vsphere", hosts{{Name: "localhost"}}, vm("1", "a")), inv(2, 0, "vsphere", hosts{{Name: "localhost"}}, vm("1", "b"))},
		"other hosts":        {inv(1, 0, "proxmox", two, vm("100", "web")), inv(2, 0, "proxmox", hosts{{Name: "pve1"}, {Name: "pve3"}}, vm("100", "web"))},
		"containers":         {inv(1, 0, "docker", hosts{{Name: "srv"}}, vm("a", "nginx")), inv(2, 0, "docker", hosts{{Name: "srv"}}, vm("a", "nginx"))},
		"different platform": {inv(1, 0, "proxmox", two, vm("100", "web")), inv(2, 0, "vsphere", two, vm("100", "web"))},
	} {
		if out := oneOfEach(pair[:]); len(out) != 2 {
			t.Errorf("%s: %d inventories", name, len(out))
		}
	}
}
