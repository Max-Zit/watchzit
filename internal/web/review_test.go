package web_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/max-zit/watchzit/internal/store"
)

// signInOperator makes the operator "op" and signs it in.
func signInOperator(t *testing.T, e *env, admin *client) *client {
	t.Helper()
	admin.post("/users", "username", "op", "password", "operator password 1", "role", "operator")
	op := e.client("192.168.1.31")
	op.post("/login", "username", "op", "password", "operator password 1")
	e.enroll(op)
	op.post("/account/password", "current", "operator password 1", "password", "new operator pass 1", "password2", "new operator pass 1")
	return op
}

func userID(t *testing.T, e *env, name string) int64 {
	t.Helper()
	us, err := e.st.Users(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range us {
		if u.Username == name {
			return u.ID
		}
	}
	t.Fatalf("no user %s", name)
	return 0
}

// TestOperatorCannotRedirectSecrets: stored passwords go to a device's
// address and operators never see them, so an operator may not point them at
// another host: no new address for a device that holds passwords, no SNMP
// profile, and no SNMP in the discovery ranges it adds.
func TestOperatorCannotRedirectSecrets(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin, _ := e.setupAdmin("192.168.1.10")
	op := signInOperator(t, e, admin)

	prof, err := e.st.CreateSNMPProfile(ctx, store.SNMPProfileInput{Name: "lan", Version: 2, Port: 161, Community: "s3cret-community"})
	if err != nil {
		t.Fatal(err)
	}
	sw, _ := e.st.CreateDevice(ctx, store.DeviceInput{Name: "core", Address: "10.0.0.1", Kind: "switch", SNMP: prof})
	plain, _ := e.st.CreateDevice(ctx, store.DeviceInput{Name: "printer", Address: "10.0.0.9", Kind: "printer"})
	srv, _ := e.st.CreateDevice(ctx, store.DeviceInput{Name: "db", Address: "10.0.0.20", Kind: "server"})
	if _, err := e.st.CreateCheck(ctx, srv, store.CheckInput{Type: store.CheckSSH, Params: store.CheckParams{User: "monitor", Secret: "ssh password", Port: 22}}); err != nil {
		t.Fatal(err)
	}

	edit := func(c *client, id int64, name, addr, snmp string) resp {
		return c.post("/devices/"+itoa64(id)+"/edit", "name", name, "address", addr, "kind", "server", "snmp", snmp)
	}
	// the SNMP device and the device with an SSH password keep their address
	if r := edit(op, sw, "core", "203.0.113.5", itoa64(prof)); r.code != http.StatusForbidden {
		t.Fatalf("operator moved the SNMP device: %d", r.code)
	}
	if r := edit(op, srv, "db", "203.0.113.5", "0"); r.code != http.StatusForbidden {
		t.Fatalf("operator moved the device with a password: %d", r.code)
	}
	if d, _ := e.st.DeviceByID(ctx, srv); d.Address != "10.0.0.20" {
		t.Fatalf("address changed: %s", d.Address)
	}
	// other changes are fine, and so is a device without passwords
	if r := edit(op, srv, "db-1", "10.0.0.20", "0"); r.code != http.StatusSeeOther {
		t.Fatalf("operator renamed: %d %s", r.code, r.body)
	}
	if r := edit(op, plain, "printer", "10.0.0.10", "0"); r.code != http.StatusSeeOther {
		t.Fatalf("operator moved a device without passwords: %d", r.code)
	}
	// no SNMP profile for an operator: not on a device, not in bulk, not on a new one
	if r := edit(op, plain, "printer", "10.0.0.10", itoa64(prof)); r.code != http.StatusForbidden {
		t.Fatalf("operator chose a profile: %d", r.code)
	}
	if r := op.post("/devices/bulk", "id", itoa64(plain), "action", "snmp", "snmp", itoa64(prof)); r.code != http.StatusForbidden {
		t.Fatalf("operator set a profile in bulk: %d", r.code)
	}
	if r := op.post("/devices/new", "name", "trap", "address", "203.0.113.9", "kind", "switch", "snmp", itoa64(prof)); r.code != http.StatusForbidden {
		t.Fatalf("operator added a device with a profile: %d", r.code)
	}
	if b := op.get("/devices/" + itoa64(plain) + "/edit").body; strings.Contains(b, `<select name="snmp"`) {
		t.Fatal("the operator gets the SNMP profile choice")
	}
	// an administrator may do all of it
	if r := edit(admin, sw, "core", "10.0.0.2", itoa64(prof)); r.code != http.StatusSeeOther {
		t.Fatalf("administrator moved the SNMP device: %d", r.code)
	}

	// discovery: an operator's range is scanned without SNMP
	op.post("/discovery/ranges", "cidr", "203.0.113.0/30", "every", "")
	admin.post("/discovery/ranges", "cidr", "10.0.1.0/30", "every", "")
	rs, _ := e.st.DiscoveryRanges(ctx)
	if len(rs) != 2 {
		t.Fatalf("ranges %+v", rs)
	}
	for _, r := range rs {
		if want := r.CIDR == "10.0.1.0/30"; r.SNMP != want {
			t.Fatalf("range %s snmp %v", r.CIDR, r.SNMP)
		}
	}
	if b := op.get("/discovery").body; !strings.Contains(b, "without SNMP") {
		t.Fatal("the operator's range is not marked")
	}
}

// TestAccountPageStopsGuessing: wrong authenticator codes on the account
// page count like failed sign-ins, and past the limit the session ends.
func TestAccountPageStopsGuessing(t *testing.T) {
	e := newEnv(t)
	admin, _ := e.setupAdmin("192.168.1.10")
	op := signInOperator(t, e, admin)
	ended := false
	for i := 0; i < 40 && !ended; i++ {
		r := op.post("/account/recovery", "code", "000000")
		ended = r.code == http.StatusSeeOther && r.loc == "/login"
	}
	if !ended {
		t.Fatal("endless guesses on the account page")
	}
	if r := op.get("/devices"); r.code != http.StatusSeeOther || !strings.HasPrefix(r.loc, "/login") {
		t.Fatalf("session still open: %d %s", r.code, r.loc)
	}
}

// TestPasswordResetEndsTokens: an administrator's reset ends the user's API
// tokens too; the user's own change keeps them.
func TestPasswordResetEndsTokens(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin, _ := e.setupAdmin("192.168.1.10")
	op := signInOperator(t, e, admin)
	id := userID(t, e, "op")
	_, tok, err := e.st.CreateAPIToken(ctx, id, "script", "", 30)
	if err != nil {
		t.Fatal(err)
	}
	op.post("/account/password", "current", "new operator pass 1", "password", "newer operator pass 2", "password2", "newer operator pass 2")
	if _, _, err := e.st.UserByAPIToken(ctx, tok, "192.168.1.31"); err != nil {
		t.Fatalf("own change ended the token: %v", err)
	}
	if r := admin.post("/users/"+itoa64(id)+"/password", "password", "reset password 123"); r.code != http.StatusSeeOther {
		t.Fatalf("reset: %d", r.code)
	}
	if _, _, err := e.st.UserByAPIToken(ctx, tok, "192.168.1.31"); err == nil {
		t.Fatal("the token works after an administrator's reset")
	}
}

// TestEnrollJoinsOnlyItsOwnAddress: a new agent joins an existing device
// only when it connects from the device's address and reports that address
// as its own (and in the code's group); never by what it reports alone.
func TestEnrollJoinsOnlyItsOwnAddress(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.setupAdmin("192.168.1.10")
	site, _ := e.st.CreateGroup(ctx, "Site A", "")
	siteB, _ := e.st.CreateGroup(ctx, "Site B", "")
	router, _ := e.st.CreateDevice(ctx, store.DeviceInput{Name: "router", Address: "198.51.100.1", Kind: "router"})
	fs, _ := e.st.CreateDevice(ctx, store.DeviceInput{Name: "fs", Address: "10.1.0.5", Kind: "server", GroupID: site})
	other, _ := e.st.CreateDevice(ctx, store.DeviceInput{Name: "web", Address: "10.1.0.6", Kind: "server"})
	enroll := func(group int64, addrs []string, ip string) int64 {
		t.Helper()
		_, tok, err := e.st.CreateEnrollToken(ctx, "t", group, 1, 1, "admin")
		if err != nil {
			t.Fatal(err)
		}
		pub := make([]byte, 32)
		copy(pub, ip+strings.Join(addrs, ","))
		ai, err := e.st.EnrollAgent(ctx, tok, pub, "pc", "Windows 11", "1.10.0", addrs, ip)
		if err != nil {
			t.Fatal(err)
		}
		return ai.DeviceID
	}
	// claims the router's address from somewhere else: a new device
	if id := enroll(0, []string{"198.51.100.1"}, "203.0.113.7"); id == router {
		t.Fatal("joined the router by a claimed address")
	}
	// a site behind NAT connects from the router's address: not its own, new device
	if id := enroll(0, []string{"10.9.9.9"}, "198.51.100.1"); id == router {
		t.Fatal("joined the router through NAT")
	}
	// from the device's address and its own: joins, in the code's group only
	if id := enroll(0, []string{"10.1.0.6"}, "10.1.0.6"); id != other {
		t.Fatalf("did not join web: %d", id)
	}
	if id := enroll(siteB, []string{"10.1.0.5"}, "10.1.0.5"); id == fs {
		t.Fatal("joined a device of another group")
	}
	// behind NAT a computer connects from the router's public address and
	// names it as its own: never the router, firewall or a device that stored
	// passwords go to — a new device instead
	if id := enroll(0, []string{"10.9.9.8", "198.51.100.1"}, "198.51.100.1"); id == router {
		t.Fatal("joined the router at the NAT address")
	}
	fw, _ := e.st.CreateDevice(ctx, store.DeviceInput{Name: "fw", Address: "198.51.100.2", Kind: "firewall"})
	if id := enroll(0, []string{"198.51.100.2"}, "198.51.100.2"); id == fw {
		t.Fatal("joined the firewall")
	}
	db, _ := e.st.CreateDevice(ctx, store.DeviceInput{Name: "db", Address: "198.51.100.3", Kind: "server"})
	if _, err := e.st.CreateCheck(ctx, db, store.CheckInput{Type: store.CheckSSH, Params: store.CheckParams{User: "monitor", Secret: "ssh password", Port: 22}}); err != nil {
		t.Fatal(err)
	}
	if id := enroll(0, []string{"198.51.100.3"}, "198.51.100.3"); id == db {
		t.Fatal("joined a server that holds a password")
	}
	// a plain computer at its own address still joins
	pc, _ := e.st.CreateDevice(ctx, store.DeviceInput{Name: "desk", Address: "10.1.0.7", Kind: "pc"})
	if id := enroll(0, []string{"10.1.0.7"}, "10.1.0.7"); id != pc {
		t.Fatalf("did not join the pc: %d", id)
	}
}
