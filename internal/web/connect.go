package web

import (
	"context"
	"encoding/json"
	"errors"
	"html"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/net/idna"

	"github.com/max-zit/watchzit/internal/store"
)

// CONNECT v1: connecting a central console (FullZit) with one click instead
// of copied tokens. FullZit opens /connect in the administrator's browser,
// the administrator allows it with a confirmation, and the two servers
// exchange a one-time code for the tokens (an OAuth 2.0 authorization code
// with PKCE, reduced to what is needed). The same in every Zit product.
//
// Anybody can send an administrator a link to /connect with an address of
// their own. So an address this console does not know yet is never offered
// for approval: the administrator types it, and the two must be equal.

const (
	connectCallback = "/connect/callback"
	connectPurpose  = "connect.request"
	connectPageLife = 15 * time.Minute // how long a shown page can be allowed
	connectFresh    = 5 * time.Minute  // how recent a single sign-on must be
	connectBadMax   = 10               // wrong codes per address and minute
	connectBody     = 4 << 10
)

// connectCalls is all an action token of a connection may do. The last one
// needs the network action permission too.
var connectCalls = []string{
	"POST /api/v1/problems/{id}/ack",
	"POST /api/v1/maintenance",
	"POST /api/v1/maintenance/{id}/end",
	"GET /api/v1/devices/{id}/port-forwards",
	"GET /api/v1/devices/{id}/config-changes",
	"GET /api/v1/ops/{id}",
	"POST /api/v1/devices/{id}/ops",
}

// connectReq is a checked request of FullZit. It travels through the page
// sealed with the server's key, never as plain form fields.
type connectReq struct {
	RedirectURI string    `json:"r"`
	Origin      string    `json:"o"`
	Host        string    `json:"h"`
	Name        string    `json:"n"`
	State       string    `json:"s"`
	Challenge   string    `json:"c"`
	Act         bool      `json:"a"` // it asks for actions too
	User        int64     `json:"u"`
	At          time.Time `json:"t"`
}

var (
	connectStateRE     = regexp.MustCompile(`^[A-Za-z0-9_-]{32,200}$`)
	connectChallengeRE = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	connectVerifierRE  = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)
	connectHostRE      = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)
)

// webOrigin returns the origin (https://host[:port], punycode, without the
// default port) and the host[:port] of an https address. An IPv6 address is
// refused: the Content-Security-Policy has no form for it.
func webOrigin(u *url.URL) (origin, host string, ok bool) {
	h := strings.ToLower(u.Hostname())
	if u.Scheme != "https" || u.User != nil || u.Opaque != "" || h == "" {
		return "", "", false
	}
	if a, err := netip.ParseAddr(h); err == nil {
		if !a.Is4() {
			return "", "", false
		}
	} else {
		if h, err = idna.Lookup.ToASCII(h); err != nil || !connectHostRE.MatchString(h) || strings.Contains(h, "..") {
			return "", "", false
		}
	}
	port := u.Port()
	if port == "" && strings.HasSuffix(u.Host, ":") {
		return "", "", false
	}
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", "", false
		}
		if n != 443 {
			h += ":" + strconv.Itoa(n)
		}
	}
	return "https://" + h, h, true
}

// typedOrigin reads the address of FullZit as an administrator types it
// ("" when it is none).
func typedOrigin(s string) string {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" {
		return ""
	}
	o, _, _ := webOrigin(u)
	return o
}

// parseConnect checks everything FullZit sends; anything unknown, repeated
// or wrong is refused. back: the page already opened itself again (b=1).
func parseConnect(raw string) (q connectReq, back, ok bool) {
	if len(raw) > 2000 {
		return q, false, false
	}
	v, err := url.ParseQuery(raw)
	if err != nil {
		return q, false, false
	}
	known := []string{"client", "v", "name", "redirect_uri", "state", "code_challenge", "access", "b"}
	for k, x := range v {
		if !slices.Contains(known, k) || len(x) != 1 {
			return q, false, false
		}
	}
	if _, back = v["b"]; back && v.Get("b") != "1" {
		return q, false, false
	}
	access := v.Get("access")
	if v.Get("client") != "fullzit" || v.Get("v") != "1" || access != "read" && access != "read_act" {
		return q, back, false
	}
	q = connectReq{RedirectURI: v.Get("redirect_uri"), State: v.Get("state"), Challenge: v.Get("code_challenge"), Act: access == "read_act"}
	if !connectStateRE.MatchString(q.State) || !connectChallengeRE.MatchString(q.Challenge) || len(q.RedirectURI) > 300 || strings.ContainsAny(q.RedirectURI, "?#\\") {
		return q, back, false
	}
	u, err := url.Parse(q.RedirectURI)
	if err != nil || u.EscapedPath() != connectCallback {
		return q, back, false
	}
	if q.Origin, q.Host, ok = webOrigin(u); !ok {
		return q, back, false
	}
	// the name is text of a stranger: short, one line, shown escaped
	q.Name = strings.TrimSpace(strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, v.Get("name")))
	if n := []rune(q.Name); len(n) > 60 {
		q.Name = string(n[:60])
	}
	return q, back, true
}

// link is the page's own address with the same request.
func (q connectReq) link() string {
	access := "read"
	if q.Act {
		access = "read_act"
	}
	return "/connect?" + url.Values{"client": {"fullzit"}, "v": {"1"}, "name": {q.Name}, "redirect_uri": {q.RedirectURI}, "state": {q.State},
		"code_challenge": {q.Challenge}, "access": {access}, "b": {"1"}}.Encode()
}

// bounce opens a page of this console from this console. The session cookie
// is SameSite=Strict: a browser that comes from another site's page does
// not send it, but it does for the page this one opens by itself.
func bounce(w http.ResponseWriter, to string) {
	h := w.Header()
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	to = html.EscapeString(to)
	_, _ = io.WriteString(w, `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="robots" content="noindex"><meta http-equiv="refresh" content="0;url=`+to+`"><title>WatchZit</title></head><body><p><a href="`+to+`">Continue</a></p></body></html>`) // #nosec G705 -- a path of this console, escaped
}

type connectData struct {
	Q     connectReq
	Req   string            // sealed
	Known *store.Connection // nil: an address this console does not know
	Addr  string            // as typed
	// What is ticked.
	Actions, Ops bool
	OpsOff       bool // network actions are off in this console
	Confirm      string
	Fresh        bool // a single sign-on just now confirms it
	SelfSSO      bool // that single sign-on is the FullZit that asks
	Again        string
	Days         int
}

func (s *Server) connectError(w http.ResponseWriter, r *http.Request, msg string) {
	s.render(w, r, http.StatusBadRequest, "connecterror", &Page{Title: "Connect FullZit", Error: translate(s.lang(r, userFrom(r)), msg)})
}

const (
	msgConnectBad = "This connection request is not valid. Start it again in FullZit."
	msgConnectOld = "This page is too old. Start the connection again in FullZit."
)

// handleConnect shows what FullZit asks for (GET /connect).
func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	q, back, ok := parseConnect(r.URL.RawQuery)
	if !ok {
		s.connectError(w, r, msgConnectBad)
		return
	}
	if userFrom(r) == nil && !back {
		bounce(w, q.link())
		return
	}
	s.requireUser(s.requireAdmin(func(w http.ResponseWriter, r *http.Request) {
		q.User, q.At = userFrom(r).ID, s.now()
		s.audit(r, "connect.show", "connection:"+q.Host, "FullZit at %s asks for a connection", q.Origin)
		s.showConnect(w, r, http.StatusOK, &connectData{Q: q, Actions: q.Act}, "")
	})).ServeHTTP(w, r)
}

// connectCSP lets the form of this one page end at FullZit: Chrome applies
// form-action to the redirect after a form too.
func connectCSP(origin string) string {
	return strings.Replace(consoleCSP, "form-action 'self'", "form-action 'self' "+origin, 1)
}

func (s *Server) showConnect(w http.ResponseWriter, r *http.Request, status int, d *connectData, errMsg string) {
	u := userFrom(r)
	c, err := s.store.ConnectionByOrigin(r.Context(), d.Q.Origin)
	switch {
	case err == nil && c.Active: // (one that ended vouches for nothing any more)
		d.Known = c
	case err == nil:
	case !errors.Is(err, store.ErrNotFound):
		s.serverError(w, r, err)
		return
	}
	raw, err := json.Marshal(d.Q)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	d.Req = s.store.SealSecret(connectPurpose, string(raw))
	d.OpsOff, d.Confirm, d.Days = !s.NetOpsAllowed(r.Context()), stepKind(u), store.ConnectDays(u.Source)
	// also with a second factor: that FullZit could have made the account
	d.SelfSSO = u.Source == store.SourceSSO && d.Known == nil && s.ssoIs(r.Context(), d.Q.Origin)
	if d.Confirm == stepSSO {
		d.Fresh = !d.SelfSSO && s.signedInWithin(r, connectFresh)
		d.Again = "/login/sso?next=" + url.QueryEscape(d.Q.link())
	}
	p := &Page{Title: "Connect FullZit", Data: d}
	if errMsg != "" {
		p.Error = translate(s.lang(r, u), errMsg)
	}
	w.Header().Set("Content-Security-Policy", connectCSP(d.Q.Origin))
	s.render(w, r, status, "connect", p)
}

// openConnect reads the sealed request of the page: only one this server
// showed this administrator a moment ago.
func (s *Server) openConnect(r *http.Request) (connectReq, bool) {
	var q connectReq
	raw, err := s.store.OpenSecret(connectPurpose, r.PostFormValue("req"))
	if err != nil || raw == "" || json.Unmarshal([]byte(raw), &q) != nil {
		return q, false
	}
	age := s.now().Sub(q.At)
	return q, q.User == userFrom(r).ID && age >= 0 && age <= connectPageLife
}

// handleConnectDecide is Allow or Cancel (POST /connect).
func (s *Server) handleConnectDecide(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	q, ok := s.openConnect(r)
	if !ok {
		s.connectError(w, r, msgConnectOld)
		return
	}
	d := &connectData{Q: q, Addr: strings.TrimSpace(r.PostFormValue("addr")), Actions: q.Act && r.PostFormValue("actions") == "1"}
	d.Ops = q.Act && r.PostFormValue("ops") == "1"
	conn, err := s.store.ConnectionByOrigin(r.Context(), q.Origin)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.serverError(w, r, err)
		return
	}
	known := err == nil && conn.Active
	confirmed := known || typedOrigin(d.Addr) == q.Origin
	target := "connection:" + q.Host
	switch r.PostFormValue("action") {
	case "allow":
	case "cancel":
		s.audit(r, "connect.cancel", target, "connection with FullZit at %s refused", q.Origin)
		if !confirmed {
			// never a redirect to an address nobody here vouched for
			s.redirect(w, r, "/settings/fullzit", "Cancelled. FullZit got no access.")
			return
		}
		s.connectBack(w, r, q, "error", "access_denied")
		return
	default:
		s.connectError(w, r, msgConnectBad)
		return
	}
	fail := func(msg string) { s.showConnect(w, r, http.StatusBadRequest, d, msg) }
	switch {
	case !confirmed:
		s.audit(r, "connect.refuse", target, "the typed address is not the one that asks (%s)", q.Origin)
		fail("This is not the address the request came from. If you did not start this in your own FullZit, somebody may be trying to trick you: press Cancel.")
		return
	case d.Ops && !d.Actions:
		fail("Network actions need “Carry out actions” too.")
		return
	case s.accountLocked(w, r):
		return
	case u.Source == store.SourceSSO && !known && s.ssoIs(r.Context(), q.Origin):
		fail(msgSelfSSO)
		return
	case stepKind(u) == stepSSO && !s.signedInWithin(r, connectFresh):
		fail("Confirm with a new single sign-on first.")
		return
	case !s.stepUp(w, r, "FullZit connection", r.PostFormValue("confirm"), fail):
		return
	}
	code, err := s.store.NewConnectCode(r.Context(), store.ConnectRequest{Approver: u.ID, Session: sessionFrom(r).Hash, RedirectURI: q.RedirectURI, Origin: q.Origin, Host: q.Host,
		Challenge: q.Challenge, Actions: d.Actions, Ops: d.Ops})
	if errors.Is(err, store.ErrNotFound) {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "connect.allow", target, "FullZit at %s allowed: %s, %d days, confirmed by %s", q.Origin, connectRights(d.Actions, d.Ops), store.ConnectDays(u.Source), stepKind(u))
	s.connectBack(w, r, q, "code", code)
}

const msgSelfSSO = "You signed in through the FullZit that asks, so this sign-in cannot confirm it. Sign in with a local administrator account of WatchZit to allow it the first time."

// connectRights names the rights in the audit log.
func connectRights(actions, ops bool) string {
	switch {
	case ops:
		return "read, actions, network actions"
	case actions:
		return "read, actions"
	}
	return "read"
}

// connectBack sends the browser to FullZit's callback, written anew from the
// checked origin so no browser can read it another way: an address checked
// by parseConnect and known to (or typed by) the administrator.
func (s *Server) connectBack(w http.ResponseWriter, r *http.Request, q connectReq, key, value string) {
	h := w.Header()
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", connectCSP(q.Origin))
	http.Redirect(w, r, q.Origin+connectCallback+"?"+url.Values{key: {value}, "state": {q.State}}.Encode(), http.StatusSeeOther) // #nosec G710 -- see above
}

// ssoIs tells whether the single sign-on of this console is (also) run by
// the host of an origin. The port does not matter: it is the same machine.
func (s *Server) ssoIs(ctx context.Context, origin string) bool {
	host := func(a string) string {
		u, err := url.Parse(strings.TrimSpace(a))
		if err != nil {
			return ""
		}
		h := strings.ToLower(u.Hostname())
		if p, err := idna.Lookup.ToASCII(h); err == nil {
			h = p
		}
		return strings.TrimSuffix(h, ".")
	}
	asks, c := host(origin), s.SSO(ctx)
	var at []string
	switch c.Protocol {
	case "oidc":
		at = []string{c.Issuer}
	case "saml":
		at = []string{c.MetadataURL}
		if c.MetadataXML != "" {
			if e, err := parseIDPMetadata([]byte(c.MetadataXML)); err == nil {
				at = append(at, e.EntityID)
				for _, d := range e.IDPSSODescriptors {
					for _, x := range d.SingleSignOnServices {
						at = append(at, x.Location)
					}
				}
			}
		}
	}
	return slices.ContainsFunc(at, func(a string) bool { return host(a) == asks })
}

// ---- server to server

// badCodes limits wrong codes per address. It is apart from the sign-in
// protection: the address is FullZit's, and its administrators may sign in
// to this console from there.
type badCodes struct {
	mu sync.Mutex
	m  map[string][]time.Time
}

// limitKey is what a limit counts: an IPv4 address, or the /64 network one
// IPv6 host can choose its addresses from.
func limitKey(ip string) string {
	if a, err := netip.ParseAddr(ip); err == nil && a.Is6() {
		if p, err := a.WithZone("").Prefix(64); err == nil {
			return p.String()
		}
	}
	return ip
}

// take counts a try before it is checked, so parallel ones do not pass the
// limit together; wait > 0: too many, and how long.
func (l *badCodes) take(ip string, now time.Time) (wait time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.m == nil {
		l.m = map[string][]time.Time{}
	}
	since := now.Add(-time.Minute)
	if len(l.m) > 1000 {
		for k, v := range l.m {
			if v = prune(v, since); len(v) == 0 {
				delete(l.m, k)
			} else {
				l.m[k] = v
			}
		}
	}
	list := prune(l.m[ip], since)
	if len(list) >= connectBadMax {
		l.m[ip] = list
		return list[0].Add(time.Minute).Sub(now)
	}
	l.m[ip] = append(list, now)
	return 0
}

// give takes back a try that was no wrong code.
func (l *badCodes) give(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if v := l.m[ip]; len(v) > 1 {
		l.m[ip] = v[:len(v)-1]
	} else {
		delete(l.m, ip)
	}
}

func (s *Server) apiConnectRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/connect", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, map[string]int{"version": 1})
	})
	mux.HandleFunc("POST /api/v1/connect/token", s.apiConnectToken)
	mux.Handle("DELETE /api/v1/connect", s.apiAuth(store.RoleViewer, s.apiConnectEnd))
}

type connectTokenReq struct {
	Code        string `json:"code"`
	Verifier    string `json:"code_verifier"`
	RedirectURI string `json:"redirect_uri"`
}

type connectTokenJSON struct {
	Product     string    `json:"product"`
	InstanceID  string    `json:"instance_id"`
	ReadToken   string    `json:"read_token"`
	ActionToken *string   `json:"action_token"`
	ExpiresAt   time.Time `json:"expires_at"`
	Service     *struct{} `json:"service"` // PassZit only
}

// apiConnectToken exchanges a code for the tokens. Everything wrong gets
// one and the same answer.
func (s *Server) apiConnectToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	ctx, ip := r.Context(), limitKey(clientIP(r))
	if wait := s.badCodes.take(ip, s.now()); wait > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		apiError(w, http.StatusTooManyRequests, "too many wrong codes from this address; wait a minute")
		return
	}
	internal := func(err error) {
		s.badCodes.give(ip)
		s.log.Error("connect exchange", "err", err)
		apiError(w, http.StatusInternalServerError, "internal error")
	}
	var q connectTokenReq
	body, err := io.ReadAll(io.LimitReader(r.Body, connectBody+1))
	bad := err != nil || len(body) > connectBody || strictJSON(body, &q) != nil || q.Code == "" || !connectVerifierRE.MatchString(q.Verifier)
	var id string
	if !bad {
		// before the exchange: a failure here must not use up the code
		if id, err = s.store.InstanceID(ctx); err != nil {
			internal(err)
			return
		}
	}
	var x *store.Exchange
	ended := ""
	if !bad {
		x, ended, err = s.store.ExchangeConnectCode(ctx, q.Code, q.Verifier, q.RedirectURI)
		bad = errors.Is(err, store.ErrConnectCode)
	}
	if bad {
		if ended != "" {
			s.auditAs(r, "-", "connect.end", "connection:"+ended, "a connect code was used twice, so somebody else may have it; the connection it made was ended")
			s.log.Warn("a connect code was used twice; the connection was ended", "host", ended, "ip", ip)
		} else if x != nil {
			s.auditAs(r, "-", "connect.refuse", "connection:"+x.Host, "FullZit at %s got nothing: who allowed it is no active administrator any more", x.Origin)
		} else {
			s.auditAs(r, "-", "connect.refuse", "connection", "a wrong, used or expired connect code was sent")
		}
		apiError(w, http.StatusBadRequest, "the code is not valid")
		return
	}
	if err != nil {
		internal(err)
		return
	}
	s.badCodes.give(ip)
	out := connectTokenJSON{Product: apiProduct, InstanceID: id, ReadToken: x.ReadToken, ExpiresAt: x.ExpiresAt.UTC()}
	if x.ActionToken != "" {
		out.ActionToken = &x.ActionToken
	}
	how := "connected again"
	if x.New {
		how = "connected"
	}
	s.auditAs(r, x.Approver, "connect.exchange", "connection:"+x.Host, "FullZit at %s %s: %s, until %s", x.Origin, how, connectRights(x.ActionToken != "", x.Ops), x.ExpiresAt.UTC().Format("2006-01-02"))
	if x.New {
		s.connectNotice(x)
	}
	writeJSON(w, http.StatusOK, out)
}

// strictJSON reads one JSON object without unknown fields.
func strictJSON(b []byte, v any) error {
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return nil
}

// connectNotice mails the other administrators that a new FullZit was
// connected, where a mail server is set up: to the administrators with an
// address and to those the console backup writes to. Everybody also sees a
// notice in the console (see UnseenConnections).
func (s *Server) connectNotice(x *store.Exchange) {
	s.wg.Add(1)
	go func() { // #nosec G118 -- the mail outlives the request; own timeout
		defer s.wg.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		n := s.notifySettings(ctx)
		if !n.Email.Configured() {
			return
		}
		to, err := s.store.AdminEmails(ctx, x.ApproverID)
		if err != nil {
			s.log.Warn("connection notice", "err", err)
			return
		}
		if b, err := s.consoleBackupSettings(ctx); err != nil {
			s.log.Warn("connection notice", "err", err)
		} else if l, err := parseRecipients(b.MailTo); err == nil {
			to = append(to, l...)
		}
		slices.Sort(to)
		lang := orDefault(n.Lang, "en")
		text := translate(lang, "%s connected FullZit at %s with this WatchZit.", x.Approver, x.Origin) + "\n\n" +
			translate(lang, "If this was not expected, end the connection under Settings → FullZit connections.") + "\n\n-- \nWatchZit\n"
		for _, a := range slices.Compact(to) { // one by one: a bad address does not stop the others
			if l, err := parseRecipients(a); err != nil || len(l) != 1 {
				continue
			}
			if err := sendMail(ctx, n.Email, []string{a}, "WatchZit: "+translate(lang, "FullZit was connected"), text); err != nil {
				s.log.Warn("connection notice failed", "err", err)
			}
		}
	}()
}

// apiConnectEnd ends the connection the read token belongs to.
func (s *Server) apiConnectEnd(w http.ResponseWriter, r *http.Request) {
	t, ok := r.Context().Value(ctxAPIKey{}).(*store.APIToken)
	if !ok || t.Kind != store.TokenRead {
		apiError(w, http.StatusForbidden, "only the read token of a FullZit connection can end it")
		return
	}
	c, err := s.store.EndConnection(r.Context(), t.ConnID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.log.Error("ending a connection", "err", err)
		apiError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if err == nil {
		s.auditAs(r, "-", "connect.end", "connection:"+c.Host, "ended by FullZit at %s", c.Origin)
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---- Settings → FullZit connections

func (s *Server) handleConnections(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.Connections(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if err := s.store.SeeConnections(r.Context(), userFrom(r).ID); err != nil {
		s.log.Warn("connections seen", "err", err)
	}
	s.render(w, r, http.StatusOK, "connections", &Page{Title: "FullZit connections", Nav: "settings", Data: list})
}

func (s *Server) handleConnectionEnd(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		s.notFound(w, r)
		return
	}
	c, err := s.store.EndConnection(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		s.redirectErr(w, r, "/settings/fullzit", "The connection has already ended.")
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "connect.end", "connection:"+c.Host, "connection with FullZit at %s ended", c.Origin)
	s.redirect(w, r, "/settings/fullzit", "The connection has ended.")
}
