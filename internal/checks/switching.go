package checks

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/max-zit/watchzit/internal/store"
)

// Port security and access points read over the APIs of the devices:
// Aruba AOS-CX (REST), FortiGate for its FortiSwitches (REST, API token),
// MikroTik RouterOS (REST: 802.1X / MAC authentication of ports, ports
// that learn no addresses, CAPsMAN) and UniFi controllers.

// SwitchRead is what a port security or wireless check read, for the
// poller to keep and count.
type SwitchRead struct {
	PortSec []store.PortSecurity
	Source  string
	APs     []store.WirelessAP
	Clients int // all clients of the controller, where per-AP counts miss some
}

// PortSecAPI reads port security over a device API.
func PortSecAPI(ctx context.Context, p store.CheckParams, t Target) (*SwitchRead, error) {
	switch p.Vendor {
	case "aoscx":
		ps, err := aoscxPortSecurity(ctx, p, t)
		return &SwitchRead{PortSec: ps, Source: "aoscx"}, err
	case "fortigate":
		ps, err := fortiPortSecurity(ctx, p, t)
		return &SwitchRead{PortSec: ps, Source: "fortigate"}, err
	case "routeros":
		ps, err := routerPortSecurity(ctx, p, t)
		return &SwitchRead{PortSec: ps, Source: "routeros"}, err
	}
	return nil, errors.New("unknown manufacturer")
}

// WirelessAPI reads the access points of a controller.
func WirelessAPI(ctx context.Context, p store.CheckParams, t Target) (*SwitchRead, error) {
	switch p.Vendor {
	case "capsman":
		return capsmanAPs(ctx, p, t)
	case "unifi":
		return unifiAPs(ctx, p, t)
	}
	return nil, errors.New("unknown controller")
}

// apiClient is an HTTPS client with a cookie jar for sign-in sessions.
func apiClient(insecure bool) *http.Client {
	cl := deviceClient(insecure)
	cl.Jar, _ = cookiejar.New(nil)
	return cl
}

// apiCall sends a request and decodes a JSON answer into v (nil: ignored).
func apiCall(ctx context.Context, cl *http.Client, method, u string, body io.Reader, hdr map[string]string, v any) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return nil, err
	}
	for k, x := range hdr {
		req.Header.Set(k, x)
	}
	resp, err := cl.Do(req) // #nosec G704 -- the device's own address
	if err != nil {
		return nil, errors.New(shortErr(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return resp, errors.New("wrong user, password or token, or the user may not read this")
	}
	if resp.StatusCode/100 != 2 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		return resp, fmt.Errorf("the device answered %s", resp.Status)
	}
	if v == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		return resp, nil
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(v); err != nil {
		return resp, errors.New("the answer is not the expected JSON")
	}
	return resp, nil
}

func str(m map[string]any, keys ...string) string {
	for _, k := range keys {
		switch v := m[k].(type) {
		case string:
			if v != "" {
				return v
			}
		case float64:
			return strconv.FormatFloat(v, 'f', -1, 64)
		case bool:
			return strconv.FormatBool(v)
		}
	}
	return ""
}

func intOf(m map[string]any, key string) int {
	if v, ok := num(m[key]); ok {
		return toInt(v)
	}
	return 0
}

// ---- Aruba AOS-CX

// aoscxVersions are the REST API versions tried, newest first.
var aoscxVersions = []string{"v10.13", "v10.08", "v10.04"}

func aoscxPortSecurity(ctx context.Context, p store.CheckParams, t Target) ([]store.PortSecurity, error) {
	cl := apiClient(p.Insecure)
	base := "https://" + hostPort(t.Host, p.Port) + "/rest/"
	var ver, csrf string
	var lastErr error
	for _, v := range aoscxVersions {
		form := url.Values{"username": {p.User}, "password": {t.Secret}}
		resp, err := apiCall(ctx, cl, http.MethodPost, base+v+"/login", strings.NewReader(form.Encode()),
			map[string]string{"Content-Type": "application/x-www-form-urlencoded", "x-use-csrf-token": "true"}, nil)
		if err == nil {
			ver, csrf = v, resp.Header.Get("X-Csrf-Token")
			break
		}
		lastErr = err
		if resp == nil || (resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusBadRequest) {
			return nil, err // wrong password, no answer: no point in older versions
		}
	}
	if ver == "" {
		return nil, fmt.Errorf("the switch did not accept the REST sign-in (AOS-CX 10.04 or newer with the REST API enabled): %v", lastErr)
	}
	hdr := map[string]string{}
	if csrf != "" {
		hdr["x-csrf-token"] = csrf
	}
	defer func() {
		// switches allow few sessions at a time: always sign out
		c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_, _ = apiCall(c, cl, http.MethodPost, base+ver+"/logout", nil, hdr, nil)
	}()
	var raw json.RawMessage
	q := "attributes=name,port_security,port_access_security_violation,port_access_security_violation_shutdown,link_state,admin_state,forwarding_state&depth=2"
	if _, err := apiCall(ctx, cl, http.MethodGet, base+ver+"/system/interfaces?"+q, nil, hdr, &raw); err != nil {
		return nil, err
	}
	return parseAOSCX(raw)
}

// parseAOSCX reads the interfaces answer (an object by name, or a list).
func parseAOSCX(raw []byte) ([]store.PortSecurity, error) {
	var byName map[string]map[string]any
	var list []map[string]any
	if err := json.Unmarshal(raw, &byName); err == nil {
		for name, m := range byName {
			if m != nil {
				if _, ok := m["name"]; !ok {
					m["name"] = name
				}
				list = append(list, m)
			}
		}
	} else if err := json.Unmarshal(raw, &list); err != nil {
		return nil, errors.New("the answer is not the expected JSON")
	}
	out := []store.PortSecurity{}
	for _, m := range list {
		sec, _ := m["port_security"].(map[string]any)
		if on, _ := sec["enable"].(bool); !on {
			continue
		}
		ps := store.PortSecurity{Port: str(m, "name"), MaxMACs: intOf(sec, "client_limit")}
		if v, _ := m["port_access_security_violation"].(map[string]any); v != nil {
			ps.Action = str(v, "action")
		}
		fwd, _ := m["forwarding_state"].(map[string]any)
		shut, _ := m["port_access_security_violation_shutdown"].(bool)
		switch {
		case shut:
			ps.Status = store.PortSecShutdown
		case str(fwd, "blocking_trigger") == "PORT_ACCESS_SECURITY":
			ps.Status = store.PortSecViolation
		case str(m, "link_state") == "down":
			ps.Status = store.PortSecDown
		default:
			ps.Status = store.PortSecure
		}
		if ps.Port != "" {
			out = append(out, ps)
		}
	}
	return out, nil
}

// ---- FortiGate (FortiLink switches)

func fortiPortSecurity(ctx context.Context, p store.CheckParams, t Target) ([]store.PortSecurity, error) {
	cl := deviceClient(p.Insecure)
	base := "https://" + hostPort(t.Host, p.Port) + "/api/v2/"
	hdr := map[string]string{"Authorization": "Bearer " + t.Secret, "Accept": "application/json"}
	var cfg struct {
		Results []map[string]any `json:"results"`
	}
	if _, err := apiCall(ctx, cl, http.MethodGet, base+"cmdb/switch-controller/managed-switch", nil, hdr, &cfg); err != nil {
		return nil, err
	}
	var mon struct {
		Results json.RawMessage `json:"results"`
	}
	_, merr := apiCall(ctx, cl, http.MethodGet, base+"monitor/switch-controller/managed-switch/status", nil, hdr, &mon)
	links := map[string]string{}
	if merr == nil {
		links = fortiLinks(mon.Results)
	}
	return parseForti(cfg.Results, links), nil
}

// fortiLinks reads the link state of switch ports from the monitor answer
// ("switch/port" → "up" or "down"); fields that are missing are skipped.
func fortiLinks(raw json.RawMessage) map[string]string {
	out := map[string]string{}
	var list []map[string]any
	if json.Unmarshal(raw, &list) != nil {
		var one map[string]any
		if json.Unmarshal(raw, &one) != nil {
			return out
		}
		list = []map[string]any{one}
	}
	for _, sw := range list {
		id := str(sw, "switch-id", "name", "serial")
		ports, _ := sw["ports"].([]any)
		for _, x := range ports {
			pm, _ := x.(map[string]any)
			name, st := str(pm, "interface", "port-name", "name"), strings.ToLower(str(pm, "status"))
			if name != "" && (st == "up" || st == "down") {
				out[id+"/"+name] = st
			}
		}
	}
	return out
}

func parseForti(switches []map[string]any, links map[string]string) []store.PortSecurity {
	out := []store.PortSecurity{}
	for _, sw := range switches {
		id := str(sw, "switch-id", "name")
		ports, _ := sw["ports"].([]any)
		for _, x := range ports {
			pm, _ := x.(map[string]any)
			name := str(pm, "port-name")
			limit := intOf(pm, "learning-limit")
			sticky := str(pm, "sticky-mac") == "enable"
			policy := str(pm, "port-security-policy")
			if name == "" || (limit <= 0 && !sticky && policy == "") {
				continue
			}
			ps := store.PortSecurity{Port: id + "/" + name, MaxMACs: limit, Status: store.PortSecure}
			var parts []string
			if policy != "" {
				parts = append(parts, "802.1X "+policy)
			}
			if sticky {
				parts = append(parts, "sticky MAC")
			}
			ps.Action = strings.Join(parts, ", ")
			if str(pm, "status") == "down" || links[id+"/"+name] == "down" {
				ps.Status = store.PortSecDown
			}
			out = append(out, ps)
		}
	}
	return out
}

// ---- MikroTik RouterOS

func routerPortSecurity(ctx context.Context, p store.CheckParams, t Target) ([]store.PortSecurity, error) {
	get := rosGetter(ctx, p, t)
	var state, active, bridgePorts []map[string]any
	errState := get("interface/dot1x/server/state", rosRows(&state, "interface", "status"))
	_ = get("interface/dot1x/server/active", rosRows(&active, "interface", "client-mac"))
	errPorts := get("interface/bridge/port", rosRows(&bridgePorts, "interface", "learn", "disabled", "inactive"))
	if errState != nil && errPorts != nil {
		return nil, errState
	}
	return parseRouterPortSec(state, active, bridgePorts), nil
}

func parseRouterPortSec(state, active, bridgePorts []map[string]any) []store.PortSecurity {
	sessions := map[string]int{}
	lastMAC := map[string]string{}
	for _, a := range active {
		ifc := str(a, "interface")
		sessions[ifc]++
		if m := str(a, "client-mac"); m != "" {
			lastMAC[ifc] = strings.ToLower(m)
		}
	}
	out := []store.PortSecurity{}
	seen := map[string]bool{}
	for _, s := range state {
		ifc := str(s, "interface")
		if ifc == "" || seen[ifc] {
			continue
		}
		seen[ifc] = true
		ps := store.PortSecurity{Port: ifc, CurMACs: sessions[ifc], LastMAC: lastMAC[ifc], Action: "802.1X / MAC authentication"}
		switch str(s, "status") {
		case "authorized":
			ps.Status = store.PortSecure
		case "rejected-holding":
			ps.Status = store.PortSecViolation
		case "iface-down":
			ps.Status = store.PortSecDown
		default:
			ps.Status = store.PortSecUnauth
		}
		out = append(out, ps)
	}
	for _, b := range bridgePorts {
		ifc := str(b, "interface")
		if ifc == "" || seen[ifc] || str(b, "learn") != "no" || str(b, "disabled") == "true" {
			continue
		}
		seen[ifc] = true
		ps := store.PortSecurity{Port: ifc, Status: store.PortSecure, Action: "learns no addresses (static hosts only)"}
		if str(b, "inactive") == "true" {
			ps.Status = store.PortSecDown
		}
		out = append(out, ps)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Port < out[j].Port })
	return out
}

// ---- CAPsMAN

func capsmanAPs(ctx context.Context, p store.CheckParams, t Target) (*SwitchRead, error) {
	get := rosGetter(ctx, p, t)
	var caps, regs []map[string]any
	capKeys := []string{"base-mac", "address", "identity", "name", "common-name", "state", "board-name", "board"}
	err := get("interface/wifi/capsman/remote-cap", rosRows(&caps, capKeys...))
	regPath := "interface/wifi/registration-table"
	if err != nil {
		if err2 := get("caps-man/remote-cap", rosRows(&caps, capKeys...)); err2 != nil {
			return nil, fmt.Errorf("no CAPsMAN on the router (wifi or caps-man package): %v", err)
		}
		regPath = "caps-man/registration-table"
	}
	if err := get(regPath, rosRows(&regs, "interface")); err != nil { // not "no clients"
		return nil, fmt.Errorf("the clients cannot be read: %v", err)
	}
	r := parseCAPsMAN(ctx, caps, regs)
	return r, ctx.Err()
}

func parseCAPsMAN(ctx context.Context, caps, regs []map[string]any) *SwitchRead {
	r := &SwitchRead{Clients: len(regs)}
	clients := map[string]int{} // by interface
	for _, g := range regs {
		clients[str(g, "interface")]++
	}
	for _, c := range caps {
		if ctx.Err() != nil {
			break
		}
		mac := strings.ToLower(str(c, "base-mac"))
		addr := str(c, "address")
		if i := strings.IndexAny(addr, "/"); i >= 0 {
			if mac == "" {
				mac = strings.ToLower(addr[i+1:])
			}
			addr = addr[:i]
		}
		if h, _, ok := strings.Cut(addr, ":"); ok && strings.Count(addr, ":") == 1 {
			addr = h // address:port
		}
		name := str(c, "identity", "name", "common-name")
		if mac == "" {
			mac = name
		}
		st := strings.ToLower(str(c, "state"))
		ap := store.WirelessAP{MAC: mac, Name: name, Model: str(c, "board-name", "board"), Address: addr,
			Up: !strings.Contains(st, "fail") && !strings.Contains(st, "disconn") && !strings.Contains(st, "reject")}
		for ifc, n := range clients {
			if ctx.Err() != nil {
				break
			}
			if capInterfaceOf(ifc, name) {
				ap.Clients += n
			}
		}
		r.APs = append(r.APs, ap)
	}
	return r
}

// capInterfaceOf tells whether a CAPsMAN interface belongs to the CAP of
// that identity. Interfaces named after the identity (name-format identity
// or prefix-identity, %I in the wifi package) hold it as a whole word: at
// the start or after a separator, and at the end or before one
// ("cap-lobby-1", "wifi-cap-lobby"). A bare substring is not enough:
// "cap1" is not part of "cap10".
func capInterfaceOf(ifc, identity string) bool {
	if identity == "" {
		return false
	}
	ifc, identity = strings.ToLower(ifc), strings.ToLower(identity)
	sep := func(s string, i int) bool { return i < 0 || i >= len(s) || strings.IndexByte("-_.:@ ", s[i]) >= 0 }
	for from := 0; from <= len(ifc)-len(identity); {
		i := strings.Index(ifc[from:], identity)
		if i < 0 {
			return false
		}
		i += from
		if sep(ifc, i-1) && sep(ifc, i+len(identity)) {
			return true
		}
		from = i + 1
	}
	return false
}

// ---- UniFi

func unifiAPs(ctx context.Context, p store.CheckParams, t Target) (*SwitchRead, error) {
	cl := apiClient(p.Insecure)
	base := "https://" + hostPort(t.Host, p.Port)
	body, _ := json.Marshal(map[string]string{"username": p.User, "password": t.Secret})
	hdr := map[string]string{"Content-Type": "application/json", "Accept": "application/json"}
	// UniFi OS consoles (Cloud Key Gen2+, UDM, UCG) first, then the classic controller
	prefix, logout := "/proxy/network", "/api/auth/logout"
	resp, err := apiCall(ctx, cl, http.MethodPost, base+"/api/auth/login", bytes.NewReader(body), hdr, nil)
	if err != nil {
		if resp != nil && (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) {
			return nil, err
		}
		prefix, logout = "", "/api/logout"
		if resp, err = apiCall(ctx, cl, http.MethodPost, base+"/api/login", bytes.NewReader(body), hdr, nil); err != nil {
			return nil, err
		}
	}
	if tok := resp.Header.Get("X-Csrf-Token"); tok != "" {
		hdr["X-Csrf-Token"] = tok
	}
	defer func() {
		c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_, _ = apiCall(c, cl, http.MethodPost, base+logout, nil, hdr, nil)
	}()
	sites := strings.Split(p.Site, ",")
	if p.Site == "" {
		sites = []string{"default"}
	}
	all := &SwitchRead{}
	for _, site := range sites {
		var devs struct {
			Data []map[string]any `json:"data"`
		}
		if _, err := apiCall(ctx, cl, http.MethodGet, base+prefix+"/api/s/"+url.PathEscape(site)+"/stat/device", nil, hdr, &devs); err != nil {
			if p.Site != "" {
				err = fmt.Errorf("site %s: %w", site, err)
			}
			return nil, err // not a part: the access points of the site would count as down
		}
		r := parseUniFi(devs.Data)
		all.APs, all.Clients = append(all.APs, r.APs...), all.Clients+r.Clients
	}
	return all, nil
}

func parseUniFi(devs []map[string]any) *SwitchRead {
	r := &SwitchRead{}
	for _, d := range devs {
		if str(d, "type") != "uap" {
			continue
		}
		ap := store.WirelessAP{MAC: strings.ToLower(str(d, "mac")), Name: str(d, "name", "mac"), Model: str(d, "model"), Address: str(d, "ip"),
			Up: intOf(d, "state") == 1, Clients: intOf(d, "num_sta")}
		var chs []string
		if radios, ok := d["radio_table_stats"].([]any); ok {
			for _, x := range radios {
				if rm, ok := x.(map[string]any); ok {
					if ch := intOf(rm, "channel"); ch > 0 {
						chs = append(chs, strconv.Itoa(ch))
					}
				}
			}
		}
		ap.Channels = strings.Join(chs, ", ")
		r.Clients += ap.Clients
		if ap.MAC != "" {
			r.APs = append(r.APs, ap)
		}
	}
	return r
}
