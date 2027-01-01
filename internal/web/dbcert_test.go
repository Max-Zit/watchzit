package web_test

import (
	"context"
	"strconv"
	"strings"
	"testing"
)

// TestDatabaseCertificateSwitch: an operator cannot switch the check of the
// certificate off and keep the saved password.
func TestDatabaseCertificateSwitch(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c, _ := e.setupAdmin("192.168.1.10")
	c.post("/devices/new", "name", "db", "address", "10.0.0.1")
	c.post("/devices/1/checks", "type", "pgsql", "user", "mon", "secret", "s3cret!", "tls", "1", "interval", "60")
	cs, err := e.st.DeviceChecks(ctx, 1)
	if err != nil || len(cs) != 1 || !cs[0].Params.TLS {
		t.Fatalf("%+v %v", cs, err)
	}
	id := "/checks/" + strconv.FormatInt(cs[0].ID, 10)
	if b := c.get("/devices/1").body; !strings.Contains(b, `name="tls" value="1" checked>Only over TLS`) {
		t.Error("the settings do not show it")
	}
	c.post("/users", "username", "oper", "password", "operator password 1", "role", "operator")
	o := e.client("192.168.1.30")
	o.post("/login", "username", "oper", "password", "operator password 1")
	e.enroll(o)
	o.post("/account/password", "current", "operator password 1", "password", "new operator pass 1", "password2", "new operator pass 1")
	tls := func() bool {
		x, err := e.st.CheckByID(ctx, cs[0].ID)
		return err == nil && x.Params.TLS
	}
	r := o.post(id, "name", "PostgreSQL", "user", "mon", "port", "5432", "interval", "60", "timeout_ms", "2000")
	if !tls() || !strings.Contains(o.get(r.loc).body, "switch the certificate check off") {
		t.Error("an operator switched it off")
	}
	c.post(id, "name", "PostgreSQL", "user", "mon", "port", "5432", "interval", "60", "timeout_ms", "2000")
	if tls() {
		t.Error("an administrator cannot switch it off")
	}
}
