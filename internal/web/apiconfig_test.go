package web_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/max-zit/watchzit/internal/cfgbackup"
	"github.com/max-zit/watchzit/internal/store"
	"github.com/max-zit/watchzit/internal/web"
)

type configChange struct {
	ID             int64   `json:"id"`
	LinesAdded     int     `json:"lines_added"`
	LinesRemoved   int     `json:"lines_removed"`
	Diff           *string `json:"diff"`
	DiffTruncated  bool    `json:"diff_truncated"`
	SecretsChanged *bool   `json:"secrets_changed"`
	Note           string  `json:"note"`
}

type configChanges struct {
	Changes   []configChange `json:"changes"`
	NextAfter int64          `json:"next_after"`
	More      bool           `json:"more"`
}

// TestAPIConfigChanges: the changes of each kind of device come with the
// changed lines and without one of the planted secrets; viewers and
// configurations of an own command get only the numbers.
func TestAPIConfigChanges(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c, _ := e.setupAdmin("192.168.1.10")
	viewer, operator := e.token("viewer"), e.token("operator")
	conf := ""
	old := web.FetchConfig
	web.FetchConfig = func(context.Context, cfgbackup.Target) (*cfgbackup.Result, error) {
		return &cfgbackup.Result{Text: conf, HostKey: "k"}, nil
	}
	defer func() { web.FetchConfig = old }()

	get := func(tok string, dev int64, query string) (configChanges, string) {
		t.Helper()
		r := e.api(tok, "GET", "/api/v1/devices/"+strconv.FormatInt(dev, 10)+"/config-changes"+query, "")
		var x configChanges
		if r.code != http.StatusOK || json.Unmarshal([]byte(r.body), &x) != nil {
			t.Fatalf("%d %s", r.code, r.body)
		}
		if strings.Contains(r.body, "SeCr") {
			t.Fatalf("a secret left the console: %s", r.body)
		}
		return x, r.body
	}
	// backups saves the texts one after another as backups of a new device
	backups := func(name, method string, texts ...string) int64 {
		t.Helper()
		dev := e.device(name, store.DeviceInput{})
		p := "/devices/" + strconv.FormatInt(dev, 10) + "/backup"
		c.post(p, "method", method, "command", "show it", "user", "u", "port", "22", "secret", "x", "enabled", "1")
		for _, conf = range texts {
			c.post(p + "/run")
		}
		return dev
	}

	mt := backups("router", "mikrotik",
		"/system identity set name=a\n/ppp secret add name=bob password=SeCr1\n/snmp community add name=SeCrCommunity1\n",
		"/system identity set name=b\n/ppp secret add name=bob password=SeCr1\n/snmp community add name=SeCrCommunity1\n",
		"/system identity set name=b\n/ppp secret add name=bob password=SeCr2\n/snmp community add name=SeCrCommunity1\n",
		"/system identity set name=b\n/ppp secret add name=bob password=SeCr2\n/ppp secret add name=eve password=SeCr3 comment=\"her SeCr3\"\n/snmp community add name=SeCrCommunity2\n")
	x, body := get(operator, mt, "")
	if len(x.Changes) != 3 || x.More || x.NextAfter != x.Changes[2].ID {
		t.Fatalf("%s", body)
	}
	a, b, d := x.Changes[0], x.Changes[1], x.Changes[2]
	if a.LinesAdded != 1 || a.LinesRemoved != 1 || a.Diff == nil || !strings.Contains(*a.Diff, "+ /system identity set name=b\n") || !strings.Contains(*a.Diff, "  /ppp secret add name=bob password=[masked]\n") || *a.SecretsChanged {
		t.Fatalf("%+v", a)
	}
	if b.LinesAdded != 1 || b.LinesRemoved != 1 || b.Diff == nil || strings.Contains(*b.Diff, "+") || b.SecretsChanged == nil || !*b.SecretsChanged || !strings.Contains(b.Note, "only in secrets") {
		t.Fatalf("a changed password is not reported: %+v", b)
	}
	if d.LinesAdded != 2 || d.LinesRemoved != 1 || !*d.SecretsChanged || !strings.Contains(*d.Diff, "+ [masked]\n") {
		t.Fatalf("%+v %s", d, *d.Diff)
	}
	// paging with after
	if y, _ := get(operator, mt, "?limit=2"); len(y.Changes) != 2 || !y.More || y.NextAfter != b.ID {
		t.Fatalf("%+v", y)
	}
	if y, _ := get(operator, mt, "?after="+strconv.FormatInt(b.ID, 10)); len(y.Changes) != 1 || y.Changes[0].ID != d.ID || y.More {
		t.Fatalf("%+v", y)
	}
	if y, _ := get(operator, mt, "?after="+strconv.FormatInt(d.ID, 10)); len(y.Changes) != 0 || y.NextAfter != d.ID {
		t.Fatalf("%+v", y)
	}
	// a viewer gets the numbers
	v, body := get(viewer, mt, "")
	if len(v.Changes) != 3 || v.Changes[1].LinesAdded != 1 || strings.Contains(body, "identity") || strings.Contains(body, "masked]") {
		t.Fatalf("%s", body)
	}
	for _, y := range v.Changes {
		if y.Diff != nil || y.SecretsChanged != nil {
			t.Fatalf("%+v", y)
		}
	}

	key := func(k, host string) string {
		return "config system global\n    set hostname \"" + host + "\"\nend\nconfig vpn certificate local\n    edit \"w\"\n        set private-key \"-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIA\n" + k +
			"\n-----END ENCRYPTED PRIVATE KEY-----\"\n        set password ENC SeCr" + host + "\n    next\nend\n"
	}
	fg := backups("firewall", "fortigate", key("SeCrLine1", "f1"), key("SeCrLine2", "f1"), key("SeCrLine2", "f2"))
	x, body = get(operator, fg, "")
	if len(x.Changes) != 2 || !*x.Changes[0].SecretsChanged || strings.Contains(body, "MIIA") || !strings.Contains(*x.Changes[1].Diff, `+     set hostname "f2"`) || !*x.Changes[1].SecretsChanged {
		t.Fatalf("%s", body)
	}

	ci := backups("switch", "cisco", "version 15.2\nhostname s1\nenable secret 5 $1$SeCr$1\nsnmp-server community SeCr1 RO\nend\n",
		"version 15.2\nhostname s1\nenable secret 5 $1$SeCr$1\nusername eve privilege 15 password 0 SeCr with words\nsnmp-server community SeCr2 RO 10\nline vty 0 4\n password 7 SeCr3\nend\n")
	x, body = get(operator, ci, "")
	if len(x.Changes) != 1 || !strings.Contains(*x.Changes[0].Diff, "+ username eve privilege 15 [masked]\n") || !strings.Contains(*x.Changes[0].Diff, "+ snmp-server community [masked] RO 10\n") {
		t.Fatalf("%s", body)
	}

	// an own command has a form nobody knows, also when it looks familiar
	own := backups("own", "command", "version 1\nhostname a\nsecret SeCr1\n", "version 1\nhostname b\nsecret SeCr2\n")
	x, body = get(operator, own, "")
	if len(x.Changes) != 1 || x.Changes[0].Diff != nil || x.Changes[0].LinesAdded != 2 || x.Changes[0].Note == "" || strings.Contains(body, "hostname") {
		t.Fatalf("%s", body)
	}
	// …and stays unknown when the method of the device is changed later
	c.post("/devices/"+strconv.FormatInt(own, 10)+"/backup", "method", "cisco", "user", "u", "port", "22", "enabled", "1")
	if x, _ = get(operator, own, ""); x.Changes[0].Diff != nil {
		t.Fatal("masked by the rules of another method")
	}

	// a long comparison is cut after a whole line
	var long strings.Builder
	for i := range 4000 {
		long.WriteString("/ip firewall address-list add address=10.0." + strconv.Itoa(i/250) + "." + strconv.Itoa(i%250) + " list=l\n")
	}
	big := backups("big", "mikrotik", "/system identity set name=a\n", "/system identity set name=a\n"+long.String())
	x, _ = get(operator, big, "")
	if y := x.Changes[0]; !y.DiffTruncated || len(*y.Diff) > 64<<10 || len(*y.Diff) < 60<<10 || !strings.HasSuffix(*y.Diff, " list=l\n") || !strings.Contains(y.Note, "64 KB") || y.LinesAdded != 4000 {
		t.Fatalf("%d %v", len(*y.Diff), y.DiffTruncated)
	}
	// the version before is gone: no comparison
	if _, err := e.st.Pool().Exec(ctx, `DELETE FROM config_versions WHERE device_id=$1 AND added=0`, big); err != nil {
		t.Fatal(err)
	}
	if x, _ = get(operator, big, ""); len(x.Changes) != 1 || x.Changes[0].Diff != nil || x.Changes[0].LinesAdded != 4000 {
		t.Fatalf("%+v", x)
	}

	for path, code := range map[string]int{"/999/config-changes": 404, "/x/config-changes": 404, "/1/config-changes?after=x": 400, "/1/config-changes?after=-1": 400, "/1/config-changes?limit=51": 400} {
		if r := e.api(operator, "GET", "/api/v1/devices"+path, ""); r.code != code {
			t.Errorf("%s: %d", path, r.code)
		}
	}
	if r := e.api("", "GET", "/api/v1/devices/1/config-changes", ""); r.code != http.StatusUnauthorized {
		t.Errorf("without a token: %d", r.code)
	}
	if a := c.get("/audit?q=backup.view").body; !strings.Contains(a, "secrets masked") {
		t.Error("reading is not in the audit log")
	}
	// the page for operators still shows the configuration as it is
	if r := c.get("/devices/" + strconv.FormatInt(mt, 10) + "/configs/" + strconv.FormatInt(b.ID, 10)); !strings.Contains(r.body, "SeCr2") {
		t.Error("the page of the console changed")
	}
}

// TestAPIPortForwards: the rules of the newest configuration, for operators
// and above; comments with a secret are hidden, long ones cut.
func TestAPIPortForwards(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	operator := e.token("operator")
	dev := e.device("router", store.DeviceInput{})
	path := "/api/v1/devices/" + strconv.FormatInt(dev, 10) + "/port-forwards"
	if r := e.api(e.token("viewer"), "GET", path, ""); r.code != http.StatusForbidden {
		t.Fatalf("viewer: %d %s", r.code, r.body)
	}
	if r := e.api("", "GET", path, ""); r.code != http.StatusUnauthorized {
		t.Fatalf("without a token: %d", r.code)
	}
	if r := e.api(operator, "GET", "/api/v1/devices/999/port-forwards", ""); r.code != http.StatusNotFound {
		t.Fatalf("no device: %d", r.code)
	}
	if r := e.api(operator, "GET", path, ""); r.body != `{"supported":false,"config_at":null,"port_forwards":[]}`+"\n" {
		t.Fatalf("no configuration: %s", r.body)
	}
	save := func(method, text string) {
		t.Helper()
		e.now = e.now.Add(1)
		if _, err := e.st.AddConfigVersion(ctx, store.ConfigVersion{DeviceID: dev, At: e.now, Hash: text[:5], Content: text, Method: method}, 0); err != nil {
			t.Fatal(err)
		}
	}
	const nat = "/ip firewall nat add action=dst-nat chain=dstnat comment=\"%\" dst-port=443 in-interface=ether1 protocol=tcp to-addresses=192.168.1.10 to-ports=8443\n"
	const head = "/ppp secret add name=a password=SeCr1\n"
	save("mikrotik", head+strings.Replace(nat, "%", strings.Repeat("ž", 150), 1)+strings.Replace(nat, "%", "admin password SeCr2", 1))
	r := e.api(operator, "GET", path, "")
	var x struct {
		Supported    bool    `json:"supported"`
		ConfigAt     *string `json:"config_at"`
		PortForwards []struct {
			ExternalIP        string `json:"external_ip"`
			ExternalInterface string `json:"external_interface"`
			ExternalPort      string `json:"external_port"`
			InternalIP        string `json:"internal_ip"`
			InternalPort      string `json:"internal_port"`
			Protocol          string `json:"protocol"`
			Enabled           bool   `json:"enabled"`
			Comment           string `json:"comment"`
		} `json:"port_forwards"`
	}
	if r.code != http.StatusOK || json.Unmarshal([]byte(r.body), &x) != nil || !x.Supported || x.ConfigAt == nil || len(x.PortForwards) != 2 || strings.Contains(r.body, "SeCr") {
		t.Fatalf("%d %s", r.code, r.body)
	}
	if p := x.PortForwards[0]; p.ExternalIP != "" || p.ExternalInterface != "ether1" || p.ExternalPort != "443" || p.InternalIP != "192.168.1.10" || p.InternalPort != "8443" || p.Protocol != "tcp" || !p.Enabled || p.Comment != strings.Repeat("ž", 100) {
		t.Fatalf("%+v", p)
	}
	if x.PortForwards[1].Comment != "[masked]" {
		t.Fatalf("%+v", x.PortForwards[1])
	}
	// the list follows the newest version; an own command cannot be read
	save("mikrotik", head)
	if r := e.api(operator, "GET", path, ""); !strings.Contains(r.body, `"supported":true`) || !strings.Contains(r.body, `"port_forwards":[]`) {
		t.Fatalf("%s", r.body)
	}
	save("command", head+nat)
	if r := e.api(operator, "GET", path, ""); !strings.Contains(r.body, `"supported":false`) || !strings.Contains(r.body, `"port_forwards":[]`) {
		t.Fatalf("%s", r.body)
	}
}
