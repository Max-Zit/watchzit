package hypervisor

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestProxmoxGuestIPs: a user that may not ask the guest agents is told
// apart from machines that have none.
func TestProxmoxGuestIPs(t *testing.T) {
	code := http.StatusForbidden
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api2/json/cluster/resources":
			_, _ = io.WriteString(w, `{"data":[{"type":"node","node":"pve1","status":"online"},{"type":"qemu","vmid":100,"name":"web01","node":"pve1","status":"running"}]}`)
		case "/api2/json/nodes/pve1/qemu/100/agent/network-get-interfaces":
			w.WriteHeader(code)
		default:
			_, _ = io.WriteString(w, `{"data":null}`)
		}
	}))
	defer srv.Close()
	host, port := addrPort(t, srv)
	c := Conn{Platform: Proxmox, Address: host, Port: port, User: "monitor@pve!wz", Secret: "tok", Insecure: true, Details: true}
	first, err := Read(context.Background(), c)
	if err != nil || len(first.VMs) != 1 || !first.NoGuestIPs {
		t.Fatalf("not allowed: %+v %v", first, err)
	}
	code = http.StatusInternalServerError // "QEMU guest agent is not running"
	if inv, err := Read(context.Background(), c); err != nil || inv.NoGuestIPs {
		t.Fatalf("no agent: %+v %v", inv, err)
	}
	// a run without the details keeps what the last one with them found
	c.Details = false
	inv, err := Read(context.Background(), c)
	if err != nil || inv.NoGuestIPs {
		t.Fatalf("without details: %+v %v", inv, err)
	}
	inv.Merge(first)
	if !inv.NoGuestIPs {
		t.Error("the hint is gone after a run without details")
	}
	// the user got the right meanwhile: the next run with details says so
	c.Details = true
	if inv, err = Read(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	inv.Merge(first)
	if inv.NoGuestIPs {
		t.Error("the hint stays although the user may ask now")
	}
}
