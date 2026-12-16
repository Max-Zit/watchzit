package discovery

import "testing"

// UPS names match as whole words: "supports" and "groups" are no UPS.
func TestKindUPS(t *testing.T) {
	for _, c := range []struct {
		descr, vendor, want string
	}{
		{"APC Web/SNMP Management Card (MB:v4.1.0 PF:v6.4.6)", "", "ups"},
		{"Smart-UPS 1500", "", "ups"},
		{"Eaton 9PX UPS", "", "ups"},
		{"", "American Power Conversion Corp.", "ups"},
		{"Linux nas 5.10 supports groups", "", "server"},
		{"Storage appliance, supports snapshots", "", "other"},
		{"capacitor bank controller", "", "other"},
	} {
		h := Host{SysDescr: c.descr, Vendor: c.vendor}
		if c.want == "server" {
			h.Ports = []int{22}
		}
		if got := h.Kind(); got != c.want {
			t.Errorf("%q / %q: %s, want %s", c.descr, c.vendor, got, c.want)
		}
	}
}
