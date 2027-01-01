package web_test

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/cfgbackup"
	"github.com/max-zit/watchzit/internal/web"
)

// TestFirewallBackup: pfSense and OPNsense as methods: a save that changed
// nothing makes no version, a version comes back exactly as it was read.
func TestFirewallBackup(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c, _ := e.setupAdmin("192.168.1.10")
	conf := func(root, name, at string) string {
		return "<?xml version=\"1.0\"?>\n<" + root + ">\n\t<hostname>" + name + "</hostname>  \n\t<revision><time>" + at + "</time></revision>\n</" + root + ">\n"
	}
	var text string
	old := web.FetchConfig
	web.FetchConfig = func(context.Context, cfgbackup.Target) (*cfgbackup.Result, error) {
		return &cfgbackup.Result{Text: text, HostKey: "k"}, nil
	}
	defer func() { web.FetchConfig = old }()
	for i, m := range []string{"pfsense", "opnsense"} {
		dev := int64(i + 1)
		id := strconv.Itoa(i + 1)
		c.post("/devices/new", "name", "fw"+id, "address", "10.0.0."+id, "ping", "1")
		run := func(s string) int {
			t.Helper()
			text = s
			e.now = e.now.Add(time.Minute)
			c.post("/devices/" + id + "/backup/run")
			vs, err := e.st.ConfigVersions(ctx, dev)
			if err != nil {
				t.Fatal(err)
			}
			return len(vs)
		}
		// before this was a method of its own
		c.post("/devices/"+id+"/backup", "method", "command", "command", "cat /conf/config.xml", "user", "root", "port", "22", "secret", "s3cret!", "enabled", "1")
		if n := run(conf(m, "a", "1")); n != 1 {
			t.Fatalf("%s: %d versions", m, n)
		}
		c.post("/devices/"+id+"/backup", "method", m, "user", "root", "port", "22", "enabled", "1")
		if b, err := e.st.DeviceBackupOf(ctx, dev); err != nil || b.Method != m || b.Command != "" {
			t.Fatalf("%s: %+v %v", m, b, err)
		}
		if n := run(conf(m, "a", "2")); n != 1 {
			t.Errorf("%s: a save without a change made a version", m)
		}
		if n := run(conf(m, "b", "3")); n != 2 {
			t.Errorf("%s: %d versions after a change", m, n)
		}
		if n := run(conf(m, "b", "4")); n != 2 {
			t.Errorf("%s: %d versions, want 2", m, n)
		}
		vs, _ := e.st.ConfigVersions(ctx, dev)
		r := c.get("/devices/" + id + "/configs/" + strconv.FormatInt(vs[0].ID, 10) + "?download=1")
		if r.body != conf(m, "b", "3") || !strings.Contains(r.hdr.Get("Content-Disposition"), `.xml"`) {
			t.Errorf("%s: download %q, %s", m, r.body, r.hdr.Get("Content-Disposition"))
		}
		if n := run(conf(m, "b", "5")[:40]); n != 3 {
			t.Errorf("%s: %d versions, want the incomplete one too", m, n)
		}
		if v, _ := e.st.LatestConfig(ctx, dev); v == nil || v.Content != conf(m, "b", "3") {
			t.Errorf("%s: the incomplete one took the place of the whole one", m)
		}
		if b := c.get("/devices/" + id).body; !strings.Contains(b, map[string]string{"pfsense": "pfSense", "opnsense": "OPNsense"}[m]+" (config.xml)</b>") || !strings.Contains(b, ">incomplete<") {
			t.Errorf("%s: the device page", m)
		}
		// network actions stay off
		c.post("/devices/"+id+"/ops", "allowed", "1", "user", "root", "secret", "x")
		if o, err := e.st.DeviceOpsOf(ctx, dev); err != nil || o.Allowed {
			t.Errorf("%s: network actions: %+v %v", m, o, err)
		}
	}
}
