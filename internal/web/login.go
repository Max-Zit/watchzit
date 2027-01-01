package web

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/max-zit/watchzit/internal/auth"
	"github.com/max-zit/watchzit/internal/netacl"
	"github.com/max-zit/watchzit/internal/store"
	"github.com/max-zit/watchzit/internal/textcut"
)

type ctxKey int

const (
	ctxUser ctxKey = iota
	ctxSession
)

func userFrom(r *http.Request) *store.User {
	u, _ := r.Context().Value(ctxUser).(*store.User)
	return u
}

func sessionFrom(r *http.Request) *store.Session {
	x, _ := r.Context().Value(ctxSession).(*store.Session)
	return x
}

// cookieName: the __Host- prefix makes browsers refuse the cookie unless
// it is Secure, host-only and for path / (not possible on the dev HTTP listener).
func cookieName(r *http.Request) string {
	if r.TLS != nil {
		return "__Host-wzsession"
	}
	return "wzsession"
}

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, tok string, life time.Duration) {
	// #nosec G124 -- Secure whenever the request came over TLS; plain HTTP is only the loopback dev listener
	http.SetCookie(w, &http.Cookie{Name: cookieName(r), Value: tok, Path: "/", MaxAge: int(life.Seconds()),
		HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	// #nosec G124 -- Secure whenever the request came over TLS; plain HTTP is only the loopback dev listener
	http.SetCookie(w, &http.Cookie{Name: cookieName(r), Path: "/", MaxAge: -1, HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode})
}

// loadSession puts the user of a full session into the request context
// (and the session of any stage).
func (s *Server) loadSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(cookieName(r))
		if err != nil || strings.HasPrefix(r.URL.Path, "/static/") {
			next.ServeHTTP(w, r)
			return
		}
		sec := s.security(r.Context())
		x, err := s.store.SessionByToken(r.Context(), c.Value, time.Duration(sec.IdleMinutes)*time.Minute)
		if err != nil {
			if !errors.Is(err, store.ErrNotFound) {
				s.serverError(w, r, err)
				return
			}
			s.clearSessionCookie(w, r)
			next.ServeHTTP(w, r)
			return
		}
		ctx := context.WithValue(r.Context(), ctxSession, x)
		if x.Stage == store.StageFull {
			u, err := s.store.UserByID(r.Context(), x.UserID)
			if err != nil || u.Disabled {
				_ = s.store.DeleteSession(r.Context(), x.Hash)
				s.clearSessionCookie(w, r)
				next.ServeHTTP(w, r)
				return
			}
			_ = s.store.TouchSession(r.Context(), x)
			ctx = context.WithValue(ctx, ctxUser, u)
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// requireUser sends visitors without a full session to the sign-in, and
// users who must change their password to their account page.
func (s *Server) requireUser(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := userFrom(r)
		if u == nil {
			if n, err := s.store.UserCount(r.Context()); err == nil && n == 0 {
				http.Redirect(w, r, "/setup", http.StatusSeeOther)
				return
			}
			if r.Method == http.MethodGet {
				http.Redirect(w, r, "/login?next="+url.QueryEscape(safeNext(r.URL.RequestURI())), http.StatusSeeOther)
				return
			}
			http.Error(w, "signed out", http.StatusUnauthorized)
			return
		}
		if u.MustChangePassword && r.URL.Path != "/account" && r.URL.Path != "/account/password" {
			http.Redirect(w, r, "/account", http.StatusSeeOther)
			return
		}
		next(w, r)
	})
}

// requireWrite refuses viewers.
func (s *Server) requireWrite(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !userFrom(r).CanWrite() {
			s.forbidden(w, r)
			return
		}
		next(w, r)
	}
}

func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !userFrom(r).IsAdmin() {
			s.forbidden(w, r)
			return
		}
		next(w, r)
	}
}

// safeNext keeps only local paths (no open redirects).
func safeNext(p string) string {
	// Browsers drop tabs and newlines from URLs, so "/<TAB>/evil.example"
	// would become "//evil.example": refuse every control character.
	if strings.IndexFunc(p, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return "/"
	}
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.HasPrefix(p, "/\\") {
		return "/"
	}
	return p
}

// ---- first-run setup

type setupData struct {
	Username  string
	NeedToken bool
}

// handleSetup creates the first administrator. It works only while there
// are no users, and asks for the one-time token from the server's data
// directory, so nobody else on the network can claim a fresh server.
func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	n, err := s.store.UserCount(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if n > 0 {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	p := &Page{Title: "Set up WatchZit", Data: &setupData{NeedToken: s.setupTok() != ""}}
	if r.Method == http.MethodGet {
		s.render(w, r, http.StatusOK, "setup", p)
		return
	}
	d := p.Data.(*setupData)
	d.Username = strings.TrimSpace(r.FormValue("username"))
	fail := func(msg string) {
		p.Error = translate(s.lang(r, nil), msg)
		s.render(w, r, http.StatusBadRequest, "setup", p)
	}
	ip := clientIP(r)
	if until := s.guard.blocked(r.Context(), ip); !until.IsZero() {
		fail("Too many failed attempts from your address. Try again later.")
		return
	}
	tok := s.setupTok()
	if s.setupDone.Load() {
		// used a moment ago by another set-up
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if tok != "" && subtle.ConstantTimeCompare([]byte(strings.TrimSpace(r.FormValue("token"))), []byte(tok)) != 1 {
		s.guard.fail(r.Context(), ip, "", "setup token")
		fail("The setup token is wrong. It is in the file setup-token.txt in the server's data directory.")
		return
	}
	if r.FormValue("password") != r.FormValue("password2") {
		fail("The passwords do not match.")
		return
	}
	u, err := s.store.CreateFirstAdmin(r.Context(), store.NewUser{Username: d.Username, Password: r.FormValue("password"), DisplayName: r.FormValue("display_name")})
	if errors.Is(err, store.ErrConflict) {
		http.Redirect(w, r, "/login", http.StatusSeeOther) // somebody else was first
		return
	}
	if err != nil {
		fail(err.Error())
		return
	}
	s.setupDone.Store(true)
	s.setupToken.Store("")
	if s.SetupTokenFile != "" {
		_ = os.Remove(s.SetupTokenFile)
	}
	s.auditAs(r, u.Username, "setup", "user:"+u.Username, "first administrator created")
	s.log.Info("first administrator created", "user", u.Username, "ip", ip)
	// The administrator must set up the second factor before the session is full.
	stok, _, err := s.store.CreateSession(r.Context(), u.ID, store.StageMFA, store.MFATimeout, ip, r.UserAgent())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.setSessionCookie(w, r, stok, store.MFATimeout)
	http.Redirect(w, r, "/login/enroll", http.StatusSeeOther)
}

// ---- sign-in

type loginData struct {
	Username string
	Next     string
	SSO      string // text of the single sign-on button ("" = none)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if n, err := s.store.UserCount(r.Context()); err == nil && n == 0 {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	d := &loginData{Next: safeNext(r.FormValue("next"))}
	if c := s.SSO(r.Context()); c.Protocol != "" {
		d.SSO = c.label()
	}
	p := &Page{Title: "Sign in", Data: d}
	if r.Method == http.MethodGet {
		if userFrom(r) != nil {
			http.Redirect(w, r, d.Next, http.StatusSeeOther)
			return
		}
		s.render(w, r, http.StatusOK, "login", p)
		return
	}
	// (names in a directory may be longer than ours, but no name is longer)
	d.Username = textcut.Cut(strings.TrimSpace(r.FormValue("username")), 256)
	ip := clientIP(r)
	lang := s.lang(r, nil)
	if until := s.guard.blocked(r.Context(), ip); !until.IsZero() {
		p.Error = translate(lang, "Too many failed attempts from your address. Try again after %s.", until.Local().Format("15:04"))
		s.render(w, r, http.StatusTooManyRequests, "login", p)
		return
	}
	busy := func() {
		p.Error = translate(lang, "The server is busy; try again in a moment.")
		s.render(w, r, http.StatusServiceUnavailable, "login", p)
	}
	if !passwordChecks.take(ip) {
		busy()
		return
	}
	defer passwordChecks.done(ip)
	if s.guard.userThrottled(d.Username) {
		_ = auth.BurnTime(r.Context(), r.FormValue("password"))
		p.Error = translate(lang, "Too many failed attempts for this user. Try again later.")
		s.render(w, r, http.StatusTooManyRequests, "login", p)
		return
	}
	// Active Directory / LDAP for usernames that are not local accounts.
	u, viaLDAP, err := s.ldapSignIn(r.Context(), d.Username, r.FormValue("password"))
	if viaLDAP && err != nil && !errors.Is(err, errLDAPCredentials) {
		var ue1 uiErr
		var ue2 *uiError
		if errors.As(err, &ue1) || errors.As(err, &ue2) {
			// a group problem: tell the user why
			s.guard.fail(r.Context(), ip, d.Username, "directory")
			s.auditAs(r, d.Username, "login.failed", "user:"+d.Username, "directory sign-in refused: %v", err)
			p.Error = s.errText(r, err)
			s.render(w, r, http.StatusForbidden, "login", p)
			return
		}
		s.log.Warn("directory sign-in failed", "user", d.Username, "err", err)
		// (no wrong password, so no address is blocked; the audit log takes only
		// so many of them from one)
		if k := clientKey(ip); s.dirFails.wait(k, s.now()) == 0 {
			s.dirFails.add(k, s.now())
			s.auditAs(r, d.Username, "login.failed", "user:"+d.Username, "directory not reachable: %v", err)
		}
		p.Error = translate(lang, "The directory (Active Directory / LDAP) cannot be reached. Try again or ask your administrator.")
		s.render(w, r, http.StatusServiceUnavailable, "login", p)
		return
	}
	if viaLDAP && err != nil {
		err = store.ErrNotFound // wrong password: like a local account
	}
	if !viaLDAP {
		u, err = s.store.CheckPassword(r.Context(), d.Username, r.FormValue("password"))
	}
	if err != nil {
		if errors.Is(err, auth.ErrBusy) {
			busy()
			return
		}
		if !errors.Is(err, store.ErrNotFound) {
			s.serverError(w, r, err)
			return
		}
		s.guard.fail(r.Context(), ip, d.Username, "password")
		s.auditAs(r, d.Username, "login.failed", "user:"+d.Username, "wrong username or password")
		p.Error = translate(lang, "Wrong username or password.")
		s.render(w, r, http.StatusUnauthorized, "login", p)
		return
	}
	if s.DevNo2FA {
		_, x, err := s.store.CreateSession(r.Context(), u.ID, store.StageMFA, store.MFATimeout, ip, r.UserAgent())
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		if s.finishLogin(w, r, x, u, "password only, development mode") {
			http.Redirect(w, r, d.Next, http.StatusSeeOther)
		}
		return
	}
	// Password ok: the second factor follows (setup if it does not exist yet).
	tok, _, err := s.store.CreateSession(r.Context(), u.ID, store.StageMFA, store.MFATimeout, ip, r.UserAgent())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.setSessionCookie(w, r, tok, store.MFATimeout)
	next := "/login/2fa"
	if !u.TOTPEnabled {
		next = "/login/enroll"
	}
	http.Redirect(w, r, next+"?next="+url.QueryEscape(d.Next), http.StatusSeeOther)
}

// mfaUser is the user of a password-verified sign-in waiting for its code.
func (s *Server) mfaUser(r *http.Request) (*store.Session, *store.User) {
	x := sessionFrom(r)
	if x == nil || x.Stage != store.StageMFA {
		return nil, nil
	}
	u, err := s.store.UserByID(r.Context(), x.UserID)
	if err != nil || u.Disabled {
		return nil, nil
	}
	return x, u
}

func (s *Server) finishLogin(w http.ResponseWriter, r *http.Request, x *store.Session, u *store.User, how string) bool {
	sec := s.security(r.Context())
	life := time.Duration(sec.SessionHours) * time.Hour
	tok, err := s.store.PromoteSession(r.Context(), x, life)
	if errors.Is(err, store.ErrNotFound) { // the account was reset or disabled, or the password changed, meanwhile
		s.clearSessionCookie(w, r)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return false
	}
	if err != nil {
		s.serverError(w, r, err)
		return false
	}
	s.setSessionCookie(w, r, tok, life)
	_ = s.store.MarkLogin(r.Context(), u.ID)
	s.guard.success(clientIP(r), u.Username)
	s.auditAs(r, u.Username, "login", "user:"+u.Username, "signed in (%s)", how)
	return true
}

type twoFAData struct {
	Next string
	Key  *keyAsk // a security key works too
}

func (s *Server) handleLogin2FA(w http.ResponseWriter, r *http.Request) {
	x, u := s.mfaUser(r)
	if u == nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if !u.TOTPEnabled {
		http.Redirect(w, r, "/login/enroll", http.StatusSeeOther)
		return
	}
	d := &twoFAData{Next: safeNext(r.FormValue("next"))}
	p := &Page{Title: "Two-factor sign-in", Data: d, Lang: s.lang(r, u)}
	show := func(status int) {
		k, err := s.askKey(r, u, x.Hash, waitLogin)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		d.Key = k
		s.render(w, r, status, "login2fa", p)
	}
	if r.Method == http.MethodGet {
		show(http.StatusOK)
		return
	}
	ip := clientIP(r)
	stop := func() {
		_ = s.store.DeleteSession(r.Context(), x.Hash)
		s.clearSessionCookie(w, r)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
	}
	if until := s.guard.blocked(r.Context(), ip); !until.IsZero() || s.guard.userThrottled(u.Username) {
		stop()
		return
	}
	if a := r.FormValue("key"); a != "" {
		how, err := s.checkKey(r, u, x.Hash, waitLogin, a)
		var ue uiErr
		if errors.As(err, &ue) { // came too late: not a wrong answer
			p.Error = p.T(string(ue))
			show(http.StatusBadRequest)
			return
		}
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		if how == "" {
			s.guard.fail(r.Context(), ip, u.Username, "security key")
			s.auditAs(r, u.Username, "login.failed", "user:"+u.Username, "security key refused")
			p.Error = p.T("The security key was not accepted.")
			show(http.StatusUnauthorized)
			return
		}
		if s.finishLogin(w, r, x, u, how) {
			http.Redirect(w, r, d.Next, http.StatusSeeOther)
		}
		return
	}
	res, how, err := s.tryCode(r, u, r.FormValue("code"), "second factor", false)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	switch res {
	case codeRight:
	case codeBlocked:
		stop()
		return
	default:
		s.auditAs(r, u.Username, "login.failed", "user:"+u.Username, "wrong second-factor code")
		p.Error = p.T(res.text())
		show(http.StatusUnauthorized)
		return
	}
	if s.finishLogin(w, r, x, u, how) {
		http.Redirect(w, r, d.Next, http.StatusSeeOther)
	}
}

type enrollData struct {
	Secret string
	QR     *auth.QR
	Codes  []string
	Next   string
}

const msgScanAgain = "The code shown before is no longer valid. Scan the new one; remove the old entry from the app."

// handleEnroll sets up the mandatory authenticator app.
func (s *Server) handleEnroll(w http.ResponseWriter, r *http.Request) {
	x, u := s.mfaUser(r)
	if u == nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if u.TOTPEnabled {
		http.Redirect(w, r, "/login/2fa", http.StatusSeeOther)
		return
	}
	d := &enrollData{Next: safeNext(r.FormValue("next"))}
	p := &Page{Title: "Set up two-factor sign-in", Data: d, Lang: s.lang(r, u)}
	// The secret belongs to this sign-in and is kept in memory: one that was
	// shown and not used is worth nothing later.
	secret := s.pending.get(x.Hash, waitEnroll, s.now())
	show := func(status int) {
		if secret == "" {
			secret = auth.NewTOTPSecret()
			s.pending.put(x.Hash, waitEnroll, secret, s.now())
		}
		d.Secret = secret
		d.QR, _ = auth.QRFor(auth.TOTPURI(secret, u.Username))
		s.render(w, r, status, "enroll", p)
	}
	if r.Method == http.MethodGet {
		show(http.StatusOK)
		return
	}
	step, ok := int64(0), false
	if secret != "" {
		step, ok = auth.TOTPVerify(secret, r.FormValue("code"), s.now(), 0)
	}
	if !ok {
		p.Error = p.T("The code is wrong. Check that the time of your phone is correct and try again.")
		if secret == "" {
			p.Error = p.T(msgScanAgain)
		}
		s.pending.wrong(x.Hash, waitEnroll)
		show(http.StatusBadRequest)
		return
	}
	plain, hashed := auth.NewRecoveryCodes()
	err := s.store.EnableTOTP(r.Context(), u.ID, x.Hash, "", secret, step, hashed)
	if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrConflict) { // reset or set up meanwhile
		s.clearSessionCookie(w, r)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.pending.drop(x.Hash, waitEnroll, secret)
	s.auditAs(r, u.Username, "2fa.enable", "user:"+u.Username, "authenticator app set up")
	if !s.finishLogin(w, r, x, u, "new authenticator") {
		return
	}
	d.Codes = plain
	p.User = nil // the page is shown in the guest layout
	s.render(w, r, http.StatusOK, "recoverycodes", p)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if x := sessionFrom(r); x != nil {
		_ = s.store.DeleteSession(r.Context(), x.Hash)
		if u := userFrom(r); u != nil {
			s.audit(r, "logout", "user:"+u.Username, "signed out")
		}
	}
	s.clearSessionCookie(w, r)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) handleLang(w http.ResponseWriter, r *http.Request) {
	l := r.FormValue("lang")
	if !validLang(l) {
		http.Error(w, "unknown language", http.StatusBadRequest)
		return
	}
	// #nosec G124 -- Secure whenever the request came over TLS; plain HTTP is only the loopback dev listener
	http.SetCookie(w, &http.Cookie{Name: "lang", Value: l, Path: "/", MaxAge: 365 * 86400, Secure: r.TLS != nil, SameSite: http.SameSiteLaxMode, HttpOnly: true})
	if u := userFrom(r); u != nil {
		_ = s.store.SetLang(r.Context(), u.ID, l)
	}
	back := "/"
	if ref, err := urlPath(r.Referer()); err == nil {
		back = safeNext(ref)
	}
	http.Redirect(w, r, back, http.StatusSeeOther)
}

// ---- brute-force protection

// loginGuard counts failed sign-ins per address and per username in
// memory. An address that reaches the limit is blocked in the database
// (so a restart does not release it), each repeated block within a day
// twice as long. A username that fails too often from many addresses is
// only throttled for the window, so a guesser cannot lock an
// administrator out for long. Loopback is never blocked: the server's own
// console must always work.
type loginGuard struct {
	store *store.Store
	now   func() time.Time
	cfg   func(ctx context.Context) SecuritySettings

	mu    sync.Mutex
	ips   map[string][]time.Time
	users map[string][]time.Time
	// wrong authenticator codes of the last 24 hours, and when the user was
	// told (factors.go)
	codes  map[string][]time.Time
	warned map[string]time.Time
}

const maxBlock = 7 * 24 * time.Hour

func newLoginGuard(st *store.Store, now func() time.Time) *loginGuard {
	return &loginGuard{store: st, now: now, ips: map[string][]time.Time{}, users: map[string][]time.Time{}, codes: map[string][]time.Time{}, warned: map[string]time.Time{}}
}

func (g *loginGuard) settings(ctx context.Context) SecuritySettings {
	if g.cfg != nil {
		return g.cfg(ctx)
	}
	x := DefaultSecurity
	if err := g.store.GetSetting(ctx, settingSecurity, &x); err != nil || x.Validate() != nil {
		return DefaultSecurity
	}
	return x
}

func isLoopback(ip string) bool {
	a, ok := netacl.AddrOf(ip)
	return ok && a.IsLoopback()
}

func prune(list []time.Time, since time.Time) []time.Time {
	out := list[:0]
	for _, t := range list {
		if t.After(since) {
			out = append(out, t)
		}
	}
	return out
}

func (g *loginGuard) blocked(ctx context.Context, ip string) time.Time {
	if isLoopback(ip) {
		return time.Time{}
	}
	until, err := g.store.BlockedUntil(ctx, clientKey(ip))
	if err != nil {
		return time.Time{}
	}
	return until
}

func (g *loginGuard) userThrottled(username string) bool {
	if username == "" {
		return false
	}
	cfg := g.settings(context.Background())
	g.mu.Lock()
	defer g.mu.Unlock()
	k := strings.ToLower(username)
	left := prune(g.users[k], g.now().Add(-time.Duration(cfg.WindowMinutes)*time.Minute))
	if len(left) == 0 {
		delete(g.users, k)
	} else {
		g.users[k] = left
	}
	return len(left) >= 4*cfg.MaxAttempts
}

func (g *loginGuard) fail(ctx context.Context, ip, username, reason string) {
	cfg := g.settings(ctx)
	since := g.now().Add(-time.Duration(cfg.WindowMinutes) * time.Minute)
	g.mu.Lock()
	for _, m := range []map[string][]time.Time{g.users, g.ips} {
		if len(m) >= 10000 { // many made-up names or addresses: forget the old ones
			for k, l := range m {
				if !l[len(l)-1].After(since) {
					delete(m, k)
				}
			}
		}
	}
	if username != "" {
		k := strings.ToLower(username)
		g.users[k] = append(prune(g.users[k], since), g.now())
	}
	var block bool
	if !isLoopback(ip) {
		// an IPv6 client has a whole /64 to pick addresses from
		ip = clientKey(ip)
		g.ips[ip] = append(prune(g.ips[ip], since), g.now())
		if len(g.ips[ip]) >= cfg.MaxAttempts {
			block = true
			delete(g.ips, ip)
		}
	}
	g.mu.Unlock()
	if block {
		d := func(strikes int) time.Duration {
			b := time.Duration(cfg.BlockMinutes) * time.Minute
			for i := 1; i < strikes && b < maxBlock; i++ {
				b *= 2
			}
			return min(b, maxBlock)
		}
		_, _ = g.store.BlockIP(ctx, ip, d, reason)
		_ = g.store.Audit(ctx, "-", ip, "login.blocked", "ip:"+ip, "address blocked after failed sign-ins ("+reason+")")
	}
}

func (g *loginGuard) success(ip, username string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.ips, clientKey(ip))
	delete(g.users, strings.ToLower(username))
}

// urlPath returns the path and query of a same-site URL (the Referer).
func urlPath(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if u.RawQuery != "" {
		return u.Path + "?" + u.RawQuery, nil
	}
	return u.Path, nil
}
