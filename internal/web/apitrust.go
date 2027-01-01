package web

import (
	"context"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/max-zit/watchzit/internal/netacl"
)

// Trusted API clients (Settings → Sign-in and security): single addresses
// of systems that use the REST API, such as a central console. A wrong or
// expired API token from them is not counted toward the address block, so
// one bad token cannot lock out everyone behind that address; they get
// 401 with WWW-Authenticate and a small limit of failed tokens per minute
// instead (so a trusted address cannot guess tokens). Sign-ins in the
// browser from these addresses stay fully protected.

const settingTrustedAPI = "api_trusted"

// TrustedAPIClients is the list of trusted API client addresses.
type TrustedAPIClients struct {
	Addresses []string `json:"addresses"`
}

// maxTrustedAPI addresses may be listed.
const maxTrustedAPI = 50

// apiTrustedFailMax failed tokens per minute from a trusted address are
// answered; the next ones get 429 until the minute is over.
const apiTrustedFailMax = 30

// parseTrustedAPI reads the addresses, one per line (or separated by
// commas or spaces). Only single addresses are allowed: an IPv4 address or
// /32, an IPv6 address or /128.
func parseTrustedAPI(text string) ([]string, error) {
	out := []string{}
	seen := map[netip.Addr]bool{}
	for _, f := range strings.FieldsFunc(text, func(r rune) bool { return r == '\n' || r == '\r' || r == ',' || r == ' ' || r == '\t' || r == ';' }) {
		a, err := parseTrustedAddr(f)
		if err != nil {
			return nil, err
		}
		if !seen[a] {
			seen[a] = true
			out = append(out, a.String())
		}
	}
	if len(out) > maxTrustedAPI {
		return nil, uiErrf("At most %d trusted API clients.", maxTrustedAPI)
	}
	return out, nil
}

func parseTrustedAddr(f string) (netip.Addr, error) {
	bad := uiErrf("%s is not a single address (an IPv4 address or /32, an IPv6 address or /128).", clipText(f, 60))
	var a netip.Addr
	if strings.Contains(f, "/") {
		p, err := netip.ParsePrefix(f)
		if err != nil || p.Bits() != p.Addr().BitLen() {
			return a, bad
		}
		a = p.Addr()
	} else {
		var err error
		if a, err = netip.ParseAddr(f); err != nil {
			return a, bad
		}
	}
	if a.Zone() != "" || a.IsUnspecified() || a.IsMulticast() {
		return a, bad
	}
	return a.Unmap(), nil
}

// TrustedAPI loads the trusted API clients.
func (s *Server) TrustedAPI(ctx context.Context) TrustedAPIClients {
	var x TrustedAPIClients
	if err := s.store.GetSetting(ctx, settingTrustedAPI, &x); err != nil {
		return TrustedAPIClients{}
	}
	return x
}

// trustedAPIClient reports whether the address is a trusted API client.
func (s *Server) trustedAPIClient(ctx context.Context, ip string) bool {
	a, ok := netacl.AddrOf(ip)
	if !ok {
		return false
	}
	for _, t := range s.TrustedAPI(ctx).Addresses {
		if b, err := netip.ParseAddr(t); err == nil && b.Unmap() == a {
			return true
		}
	}
	return false
}

// apiFailLimit counts failed API tokens of trusted addresses per minute.
type apiFailLimit struct {
	mu sync.Mutex
	m  map[string][]time.Time
}

// wait is how long the address must wait (0: it may try).
func (l *apiFailLimit) wait(ip string, now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	list := prune(l.m[ip], now.Add(-time.Minute))
	if len(list) == 0 {
		delete(l.m, ip)
		return 0
	}
	l.m[ip] = list
	if len(list) < apiTrustedFailMax {
		return 0
	}
	return list[0].Add(time.Minute).Sub(now)
}

func (l *apiFailLimit) add(ip string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.m == nil {
		l.m = map[string][]time.Time{}
	}
	if len(l.m) > 1000 { // many addresses: forget those that did not come again
		for k, v := range l.m {
			if !v[len(v)-1].After(now.Add(-time.Minute)) {
				delete(l.m, k)
			}
		}
	}
	l.m[ip] = append(prune(l.m[ip], now.Add(-time.Minute)), now)
}

func (s *Server) handleTrustedAPISave(w http.ResponseWriter, r *http.Request) {
	list, err := parseTrustedAPI(r.FormValue("addresses"))
	if err != nil {
		s.redirectErrText(w, r, "/settings/security#trusted-api", s.errText(r, err))
		return
	}
	old := s.TrustedAPI(r.Context()).Addresses
	if err := s.store.SetSetting(r.Context(), settingTrustedAPI, TrustedAPIClients{Addresses: list}); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "settings.trusted_api", "settings", "trusted API clients: %s (before: %s)", orNone(list), orNone(old))
	s.redirect(w, r, "/settings/security#trusted-api", "Saved.")
}

func orNone(l []string) string {
	if len(l) == 0 {
		return "none"
	}
	return strings.Join(l, ", ")
}

// redirectErrText answers a POST with an already translated error shown on
// the next page.
func (s *Server) redirectErrText(w http.ResponseWriter, r *http.Request, to, msg string) {
	s.flash(w, r, "!"+msg)
	http.Redirect(w, r, to, http.StatusSeeOther)
}
