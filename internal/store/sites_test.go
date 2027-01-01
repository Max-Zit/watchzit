package store

import "testing"

func TestUniFiSiteNames(t *testing.T) {
	for in, want := range map[string]string{"": "", "default": "", " default , x1ab2cd3 ,default": "default,x1ab2cd3", "x1ab2cd3": "x1ab2cd3"} {
		p := CheckParams{Vendor: "unifi", User: "u", Site: in}
		if err := p.cleanService(CheckWireless); err != nil || p.Site != want {
			t.Errorf("%q: %q %v", in, p.Site, err)
		}
	}
	for _, in := range []string{"../self", "a/b", "a?b", "a%2f", "ž", "a\nb"} {
		p := CheckParams{Vendor: "unifi", User: "u", Site: in}
		if err := p.cleanService(CheckWireless); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
	p := CheckParams{Vendor: "capsman", User: "u", Site: "x"}
	if err := p.cleanService(CheckWireless); err != nil || p.Site != "" {
		t.Errorf("CAPsMAN: %q %v", p.Site, err)
	}
}
