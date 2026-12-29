package web

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/max-zit/watchzit/internal/auth"
	"github.com/max-zit/watchzit/internal/store"
	"github.com/max-zit/watchzit/internal/webauthn"
)

// The second factor of an account: authenticator apps, security keys and
// passkeys beside them, and recovery codes. Adding or removing one needs
// what the account signs in with (the password, the directory password or
// a fresh single sign-on) and a factor it has already, so neither an open
// browser nor the password alone can plant one.

// ---- codes

// codeResult is what became of a second-factor code.
type codeResult int

const (
	codeWrong   codeResult = iota
	codeRight              //
	codeUsed               // right, but used before: not a guess, so not counted
	codeBlocked            // too many wrong ones from the address or for the user
	codeCapped             // the codes of the apps are closed for the account today
)

func (c codeResult) text() string {
	switch c {
	case codeUsed:
		return "This code was used already. Wait for the next one."
	case codeBlocked:
		return "Too many failed attempts. Try again later."
	case codeCapped:
		return "Too many wrong codes. Use a recovery code or a security key, or try again tomorrow."
	}
	return "The code is wrong or was already used."
}

// tryCode is the one place where second-factor codes are compared: a code
// of an authenticator app or, unless appOnly, a recovery code. It names
// what fitted (for the audit log) and counts wrong ones. The codes of an
// account wait for each other: a wrong one is counted before the next is
// looked at, so many requests at once get no more guesses than the limits
// allow.
func (s *Server) tryCode(r *http.Request, u *store.User, code, what string, appOnly bool) (codeResult, string, error) {
	ctx := r.Context()
	mu := &s.codeLocks[uint64(u.ID)%uint64(len(s.codeLocks))] // #nosec G115 -- ids are positive
	mu.Lock()
	defer mu.Unlock()
	if until := s.guard.blocked(ctx, clientIP(r)); !until.IsZero() || s.guard.userThrottled(u.Username) {
		return codeBlocked, "", nil
	}
	code = strings.TrimSpace(code)
	app := appOnly || len(strings.ReplaceAll(code, " ", "")) == 6
	switch {
	case app && s.guard.codesOver(u.Username):
		return codeCapped, "", nil
	case app:
		res, name, err := s.useTOTP(ctx, u.ID, code)
		if err != nil {
			return codeWrong, "", err
		}
		if res != codeWrong {
			return res, appLabel(name) + " code", nil
		}
	case code != "":
		ok, err := s.store.UseRecoveryCode(ctx, u.ID, code)
		if err != nil {
			return codeWrong, "", err
		}
		if ok {
			return codeRight, "recovery code", nil
		}
	}
	s.guard.fail(ctx, clientIP(r), u.Username, what)
	if app {
		if n, warn := s.guard.wrongCode(u.Username); warn {
			// whoever gets this far has the password already
			s.tellUser(u, clientIP(r), "Wrong sign-in codes for your WatchZit account",
				"%d wrong two-factor codes were entered for your WatchZit account.", []any{n},
				"Whoever did this knows your password or sits at a browser you left signed in. If it was not you, change your password now and tell your administrator.")
		}
	}
	return codeWrong, "", nil
}

// useTOTP accepts a current code of one of the user's authenticator apps,
// once, and names the app.
func (s *Server) useTOTP(ctx context.Context, userID int64, code string) (codeResult, string, error) {
	tf, err := s.store.GetTwoFactor(ctx, userID)
	if err != nil || !tf.Enabled {
		return codeWrong, "", err
	}
	res, name := codeWrong, ""
	for _, a := range tf.Apps {
		if step, good := auth.TOTPVerify(a.Secret, code, s.now(), a.LastStep); good {
			ok, err := s.store.UseTOTPStep(ctx, userID, a.ID, step)
			if err != nil {
				return codeWrong, "", err
			}
			if ok {
				return codeRight, a.Name, nil
			}
		}
		if _, was := auth.TOTPVerify(a.Secret, code, s.now(), 0); was {
			res, name = codeUsed, a.Name
		}
	}
	return res, name, nil
}

// appLabel names an app in the audit log.
func appLabel(name string) string {
	if name == "" {
		return "authenticator app"
	}
	return "authenticator app " + strconv.Quote(name)
}

// maxWrongCodes is how many wrong authenticator codes an account takes in
// 24 hours. Every guess has a chance with each of its apps, and whoever
// guesses has the password already; recovery codes and security keys work
// on.
const (
	maxWrongCodes  = 50
	warnWrongCodes = 5 // the user hears of it
)

// wrongCode counts a wrong authenticator code and returns how many there
// were in the last 24 hours, and whether the user should hear of it: once
// a day from the fifth on, and when the apps are closed. A sign-in that
// works does not clear them.
func (g *loginGuard) wrongCode(username string) (n int, warn bool) {
	k, now := strings.ToLower(username), g.now()
	since := now.Add(-24 * time.Hour)
	g.mu.Lock()
	defer g.mu.Unlock()
	g.codes[k] = append(prune(g.codes[k], since), now)
	n = len(g.codes[k])
	if warn = n == maxWrongCodes || n >= warnWrongCodes && !g.warned[k].After(since); warn {
		g.warned[k] = now
	}
	return n, warn
}

func (g *loginGuard) codesOver(username string) bool {
	k := strings.ToLower(username)
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(prune(slices.Clone(g.codes[k]), g.now().Add(-24*time.Hour))) >= maxWrongCodes
}

// forgetCodes: after a new password or a reset, who guessed is out.
func (g *loginGuard) forgetCodes(username string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.codes, strings.ToLower(username))
	delete(g.warned, strings.ToLower(username))
}

// ---- what waits for the next request: one entry per session and purpose,
// for a few minutes, in memory only

type pending struct {
	value   string
	tries   int
	expires time.Time
}

type pendingStore struct {
	mu sync.Mutex
	m  map[string]pending
}

const pendingLife = 10 * time.Minute

func (p *pendingStore) put(session, purpose, value string, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.m == nil {
		p.m = map[string]pending{}
	}
	for k, v := range p.m {
		if now.After(v.expires) {
			delete(p.m, k)
		}
	}
	p.m[session+" "+purpose] = pending{value: value, expires: now.Add(pendingLife)}
}

func (p *pendingStore) get(session, purpose string, now time.Time) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	v, ok := p.m[session+" "+purpose]
	if !ok || now.After(v.expires) {
		return ""
	}
	return v.value
}

// take returns the value once.
func (p *pendingStore) take(session, purpose string, now time.Time) string {
	v := p.get(session, purpose, now)
	if v != "" && !p.drop(session, purpose, v) {
		return ""
	}
	return v
}

// drop forgets the value; false when another request took it before.
func (p *pendingStore) drop(session, purpose, value string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	k := session + " " + purpose
	if v, ok := p.m[k]; !ok || v.value != value {
		return false
	}
	delete(p.m, k)
	return true
}

// wrong counts a wrong code for a secret being set up, which is given up
// after a few. (Whoever has the session has the secret: nothing can be
// guessed here, and a phone with a wrong clock must not block the address
// of the office.)
func (p *pendingStore) wrong(session, purpose string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	k := session + " " + purpose
	if v, ok := p.m[k]; ok {
		if v.tries++; v.tries >= 10 {
			delete(p.m, k)
			return
		}
		p.m[k] = v
	}
}

// Purposes of what waits.
const (
	waitEnroll   = "enroll"   // the secret of the first app
	waitApp      = "app"      // the secret of a further app
	waitRegister = "register" // the challenge for a new security key
	waitLogin    = "login"    // the challenge of the second step of the sign-in
	waitConfirm  = "confirm"  // the challenge of a confirmation on the account page
)

// ---- security keys

// relyingParty is the host name keys are bound to, and the origin the
// browser reports.
func relyingParty(r *http.Request) (string, []string) {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.ToLower(host), []string{baseURL(r)}
}

// keysPossible: browsers use keys only for a host name, never for a bare
// address.
func keysPossible(r *http.Request) bool {
	rp, _ := relyingParty(r)
	return rp != "" && net.ParseIP(strings.Trim(rp, "[]")) == nil
}

// keyAsk is what the page needs to ask for a security key (nil: none).
type keyAsk struct {
	Challenge, RPID, IDs string
}

// askKey offers the user's keys that work for this host name.
func (s *Server) askKey(r *http.Request, u *store.User, session, purpose string) (*keyAsk, error) {
	if !keysPossible(r) {
		return nil, nil
	}
	keys, err := s.store.SecurityKeys(r.Context(), u.ID)
	if err != nil {
		return nil, err
	}
	rp, _ := relyingParty(r)
	var ids []string
	for _, k := range keys {
		if k.RPID == rp {
			ids = append(ids, k.ID)
		}
	}
	if len(ids) == 0 {
		return nil, nil
	}
	return &keyAsk{Challenge: s.newChallenge(session, purpose), RPID: rp, IDs: strings.Join(ids, " ")}, nil
}

func (s *Server) newChallenge(session, purpose string) string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	c := webauthn.B64.EncodeToString(b)
	s.pending.put(session, purpose, c, s.now())
	return c
}

// checkKey checks the answer of a security key (the form field "key") and
// returns its name; "" = refused. A challenge works once: without one that
// waits (expired, or a form sent twice) the answer proves nothing and is no
// guess either, which is a uiErr.
func (s *Server) checkKey(r *http.Request, u *store.User, session, purpose, answer string) (string, error) {
	ch, err := webauthn.B64.DecodeString(s.pending.take(session, purpose, s.now()))
	if err == nil && len(ch) == 0 {
		return "", uiErr(msgTooLong)
	}
	var q webauthn.Assertion
	if err != nil || len(answer) > 16<<10 || json.Unmarshal([]byte(answer), &q) != nil {
		return "", nil
	}
	keys, err := s.store.SecurityKeys(r.Context(), u.ID)
	if err != nil {
		return "", err
	}
	rp, origins := relyingParty(r)
	for _, k := range keys {
		if k.ID != q.ID || k.RPID != rp {
			continue
		}
		n, err := webauthn.VerifyAssertion(q, webauthn.Credential{PublicKey: k.PublicKey, Alg: k.Alg, SignCount: k.SignCount}, ch, rp, origins)
		if err != nil {
			s.log.Info("security key refused", "user", u.Username, "err", err)
			return "", nil
		}
		ok, err := s.store.UseSecurityKey(r.Context(), u.ID, k.ID, n)
		if err != nil || !ok {
			return "", err
		}
		return "security key " + strconv.Quote(k.Name), nil
	}
	return "", nil
}

// ---- the account page: change the second factor

// Changes of the second factor.
const (
	addApp    = "add-app"
	addKey    = "add-key"
	removeApp = "remove-app"
	removeKey = "remove-key"
)

type factorData struct {
	Do      string
	ID      string // of the app or key to remove
	Name    string // its name
	Confirm string // stepPassword, stepLDAP or stepSSO
	SSOOk   bool   // the single sign-on is fresh enough
	Key     *keyAsk
	// the second step
	Secret string
	QR     *auth.QR
	Again  bool // the code of the new app was wrong: only the code is asked again
	Reg    *keyRegister
}

type keyRegister struct {
	Challenge, RPID, UserID, UserName, Exclude, Algs string
}

// factorTarget reads which change is asked and checks that it is possible,
// before anything is confirmed (a recovery code would be used up).
func (s *Server) factorTarget(w http.ResponseWriter, r *http.Request) *factorData {
	u := userFrom(r)
	d := &factorData{Do: r.FormValue("do"), ID: r.FormValue("id"), Confirm: identityKind(u), SSOOk: s.freshSignIn(r)}
	back := func(msg string) *factorData {
		s.redirectErr(w, r, "/account#2fa", msg)
		return nil
	}
	if !u.TOTPEnabled {
		return back("Set up two-factor sign-in first.")
	}
	tf, err := s.store.GetTwoFactor(r.Context(), u.ID)
	if err != nil {
		s.serverError(w, r, err)
		return nil
	}
	keys, err := s.store.SecurityKeys(r.Context(), u.ID)
	if err != nil {
		s.serverError(w, r, err)
		return nil
	}
	switch d.Do {
	case addApp:
		if len(tf.Apps) >= store.MaxAuthenticators {
			return back("You have as many authenticator apps as possible. Remove one first.")
		}
		return d
	case addKey:
		if !keysPossible(r) {
			return back(msgKeysNeedName)
		}
		if len(keys) >= store.MaxSecurityKeys {
			return back("You have as many security keys as possible. Remove one first.")
		}
		return d
	case removeApp:
		for _, a := range tf.Apps {
			if strconv.FormatInt(a.ID, 10) == d.ID {
				if len(tf.Apps) == 1 {
					return back("This is your only authenticator app. Add another one first.")
				}
				d.Name = orDefault(a.Name, translate(s.lang(r, u), "Authenticator app"))
				return d
			}
		}
	case removeKey:
		for _, k := range keys {
			if k.ID == d.ID {
				d.Name = k.Name
				return d
			}
		}
	}
	return back("Not found.")
}

const msgKeysNeedName = "Security keys and passkeys do not work here: the browser needs an HTTPS address with a name, not an IP address, and a certificate it trusts."

// identityKind is what the user signs in with before the second factor.
func identityKind(u *store.User) string {
	switch u.Source {
	case store.SourceLocal:
		return stepPassword
	case store.SourceLDAP:
		return stepLDAP
	}
	return stepSSO
}

// handleFactor shows the confirmation of a change.
func (s *Server) handleFactor(w http.ResponseWriter, r *http.Request) {
	if d := s.factorTarget(w, r); d != nil {
		s.showFactor(w, r, http.StatusOK, d, "")
	}
}

func (s *Server) showFactor(w http.ResponseWriter, r *http.Request, status int, d *factorData, errMsg string) {
	u, x := userFrom(r), sessionFrom(r)
	if d.Secret == "" && d.Reg == nil && !d.Again {
		k, err := s.askKey(r, u, x.Hash, waitConfirm)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		d.Key = k
	}
	p := &Page{Title: "Two-factor sign-in", Nav: "account", Data: d}
	if errMsg != "" {
		p.Error = translate(s.lang(r, u), errMsg)
	}
	s.render(w, r, status, "factor", p)
}

// handleFactorConfirm checks the password (or directory password, or a
// fresh single sign-on) and an existing factor, then starts or makes the
// change.
func (s *Server) handleFactorConfirm(w http.ResponseWriter, r *http.Request) {
	u, x := userFrom(r), sessionFrom(r)
	if s.accountLocked(w, r) {
		return
	}
	d := s.factorTarget(w, r)
	if d == nil {
		return
	}
	fail := func(msg string) { s.showFactor(w, r, http.StatusBadRequest, d, msg) }
	if d.Confirm == stepSSO && !d.SSOOk {
		fail("Confirm with a new single sign-on first.")
		return
	}
	how := ""
	ok := s.counted(w, r, "second factor change", fail, func() (checked, error) {
		if d.Confirm != stepSSO {
			if c, err := s.checkIdentity(r, u, r.FormValue("password")); err != nil || !c.ok {
				return c, err
			}
		}
		if a := r.FormValue("key"); a != "" {
			name, err := s.checkKey(r, u, x.Hash, waitConfirm, a)
			how = name
			return checked{ok: name != "", msg: "The security key was not accepted."}, err
		}
		res, name, err := s.tryCode(r, u, r.FormValue("code"), "second factor change", false)
		how = name
		return checked{ok: res == codeRight, msg: res.text(), counted: true, slip: res != codeWrong}, err
	})
	if !ok {
		return
	}
	switch d.Do {
	case addApp:
		s.showNewApp(w, r, d)
	case addKey:
		s.showNewKey(w, r, d)
	case removeApp, removeKey:
		s.removeFactor(w, r, d, how)
	}
}

// showNewApp makes and shows the secret of a further app, once and only as
// the answer to a confirmation: afterwards an open browser alone does not
// get to see it.
func (s *Server) showNewApp(w http.ResponseWriter, r *http.Request, d *factorData) {
	u, x := userFrom(r), sessionFrom(r)
	d.Secret = auth.NewTOTPSecret()
	s.pending.put(x.Hash, waitApp, d.Secret, s.now())
	d.QR, _ = auth.QRFor(auth.TOTPURI(d.Secret, u.Username))
	s.showFactor(w, r, http.StatusOK, d, "")
}

func (s *Server) showNewKey(w http.ResponseWriter, r *http.Request, d *factorData) {
	u, x := userFrom(r), sessionFrom(r)
	keys, err := s.store.SecurityKeys(r.Context(), u.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	rp, _ := relyingParty(r)
	id := make([]byte, 16) // a handle that says nothing about the user
	_, _ = rand.Read(id)
	d.Reg = &keyRegister{Challenge: s.newChallenge(x.Hash, waitRegister), RPID: rp, UserID: webauthn.B64.EncodeToString(id), UserName: u.Username}
	for _, k := range keys {
		if k.RPID == rp {
			d.Reg.Exclude = strings.TrimSpace(d.Reg.Exclude + " " + k.ID)
		}
	}
	for _, a := range webauthn.Algorithms {
		d.Reg.Algs = strings.TrimSpace(d.Reg.Algs + " " + strconv.Itoa(a))
	}
	s.showFactor(w, r, http.StatusOK, d, "")
}

const msgTooLong = "This took too long. Start again."

func (s *Server) factorDone(w http.ResponseWriter, r *http.Request, err error, done string) {
	msg := done
	switch {
	case err == nil:
	case errors.Is(err, store.ErrNotFound):
		msg = "!" + msgTooLong // the session ended or the factor is gone
	case errors.Is(err, store.ErrLastAuthenticator):
		msg = "!This is your only authenticator app. Add another one first."
	case errors.Is(err, store.ErrConflict):
		msg = "!You have as many authenticator apps as possible. Remove one first."
	case errors.Is(err, store.ErrKeyLimit):
		msg = "!You have as many security keys as possible. Remove one first."
	default:
		s.serverError(w, r, err)
		return
	}
	if e, bad := strings.CutPrefix(msg, "!"); bad {
		s.redirectErr(w, r, "/account#2fa", e)
		return
	}
	s.redirect(w, r, "/account#2fa", msg)
}

// handleFactorApp adds the app once a code proves that it holds the secret.
func (s *Server) handleFactorApp(w http.ResponseWriter, r *http.Request) {
	u, x := userFrom(r), sessionFrom(r)
	secret := s.pending.get(x.Hash, waitApp, s.now())
	if secret == "" {
		s.factorDone(w, r, store.ErrNotFound, "")
		return
	}
	step, ok := auth.TOTPVerify(secret, r.FormValue("code"), s.now(), 0)
	if !ok {
		s.pending.wrong(x.Hash, waitApp)
		again := &factorData{Do: addApp, Again: true, Name: store.FactorName(r.FormValue("name"))}
		s.showFactor(w, r, http.StatusBadRequest, again, "The code is wrong. Check that the time of your phone is correct and try again.")
		return
	}
	if !s.pending.drop(x.Hash, waitApp, secret) { // two requests at once: one app
		s.factorDone(w, r, store.ErrNotFound, "")
		return
	}
	name := store.FactorName(r.FormValue("name"))
	err := s.store.AddAuthenticator(r.Context(), u.ID, x.Hash, name, secret, step)
	if err == nil {
		s.audit(r, "2fa.app.add", "user:"+u.Username, "%s added", appLabel(name))
		s.tellUser(u, clientIP(r), "An authenticator app was added to your account",
			"The authenticator app %q was added to your WatchZit account as a second factor.", []any{orDefault(name, translate(u.Lang, "Authenticator app"))}, msgNotYouAdded)
	}
	s.factorDone(w, r, err, "Authenticator app added.")
}

const (
	msgNotYouAdded   = "If this was not you, remove it under My account → Two-factor sign-in, change your password and tell your administrator."
	msgNotYouRemoved = "If this was not you, change your password and tell your administrator."
)

// handleFactorKey registers a security key after handleFactorConfirm.
func (s *Server) handleFactorKey(w http.ResponseWriter, r *http.Request) {
	u, x := userFrom(r), sessionFrom(r)
	ch, _ := webauthn.B64.DecodeString(s.pending.take(x.Hash, waitRegister, s.now()))
	if len(ch) == 0 {
		s.factorDone(w, r, store.ErrNotFound, "")
		return
	}
	rp, origins := relyingParty(r)
	var reg webauthn.Registration
	raw := r.FormValue("registration")
	err := fmt.Errorf("unreadable registration") // (for the log only)
	var cred *webauthn.Credential
	if len(raw) <= 64<<10 && json.Unmarshal([]byte(raw), &reg) == nil {
		cred, err = webauthn.VerifyRegistration(reg, ch, rp, origins)
	}
	lang := s.lang(r, u)
	if err != nil {
		s.log.Info("security key registration refused", "user", u.Username, "err", err)
		s.redirectErr(w, r, "/account#2fa", "The security key could not be registered. Try again.")
		return
	}
	name := orDefault(store.FactorName(r.FormValue("name")), translate(lang, "Security key"))
	err = s.store.AddSecurityKey(r.Context(), u.ID, x.Hash, store.SecurityKey{ID: webauthn.B64.EncodeToString(cred.ID), RPID: rp, Name: name,
		PublicKey: cred.PublicKey, Alg: cred.Alg, SignCount: cred.SignCount})
	if errors.Is(err, store.ErrConflict) {
		s.redirectErr(w, r, "/account#2fa", "This security key is registered already.")
		return
	}
	if err == nil {
		s.audit(r, "2fa.key.add", "user:"+u.Username, "security key %q added for %s", name, rp)
		s.tellUser(u, clientIP(r), "A security key was added to your account",
			"The security key %q was added to your WatchZit account as a second factor.", []any{name}, msgNotYouAdded)
	}
	s.factorDone(w, r, err, "Security key added.")
}

func (s *Server) removeFactor(w http.ResponseWriter, r *http.Request, d *factorData, how string) {
	u, x := userFrom(r), sessionFrom(r)
	if d.Do == removeKey {
		name, err := s.store.RemoveSecurityKey(r.Context(), u.ID, x.Hash, d.ID)
		if err == nil {
			s.audit(r, "2fa.key.remove", "user:"+u.Username, "security key %q removed, confirmed by %s", name, how)
			s.tellUser(u, clientIP(r), "A security key was removed from your account",
				"The security key %q no longer works for your WatchZit account.", []any{name}, msgNotYouRemoved)
		}
		s.factorDone(w, r, err, "Security key removed.")
		return
	}
	id, _ := strconv.ParseInt(d.ID, 10, 64)
	name, err := s.store.RemoveAuthenticator(r.Context(), u.ID, x.Hash, id)
	if err == nil {
		s.audit(r, "2fa.app.remove", "user:"+u.Username, "%s removed, confirmed by %s", appLabel(name), how)
		s.tellUser(u, clientIP(r), "An authenticator app was removed from your account",
			"The authenticator app %q no longer works for your WatchZit account.", []any{orDefault(name, translate(u.Lang, "Authenticator app"))}, msgNotYouRemoved)
	}
	s.factorDone(w, r, err, "Authenticator app removed.")
}

// handleFactorRename names an app or a key; a name proves nothing, so
// nothing is asked.
func (s *Server) handleFactorRename(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	key, name := r.FormValue("kind") == "key", store.FactorName(r.FormValue("name"))
	if key && name == "" {
		name = translate(s.lang(r, u), "Security key")
	}
	err := s.store.RenameFactor(r.Context(), u.ID, key, r.FormValue("id"), name)
	if err == nil {
		s.audit(r, "2fa.rename", "user:"+u.Username, "a second factor is now called %q", name)
	}
	if errors.Is(err, store.ErrNotFound) {
		s.redirectErr(w, r, "/account#2fa", "Not found.")
		return
	}
	s.factorDone(w, r, err, "Saved.")
}

// tellUser mails the owner of an account about a change of its second
// factor, when the account has an address (from the directory or single
// sign-on) and an SMTP server is set up. It never holds up the request.
func (s *Server) tellUser(u *store.User, ip, subject, line string, args []any, hint string) {
	if u.Email == "" {
		return
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		ctx, cancel := context.WithTimeout(s.life, 90*time.Second)
		defer cancel()
		n := s.notifySettings(ctx)
		to, err := parseRecipients(u.Email)
		if err != nil || len(to) != 1 || !n.Email.Configured() {
			return
		}
		body := translate(u.Lang, line, args...) + "\n\n" +
			translate(u.Lang, "Address: %s, time: %s", ip, s.now().Local().Format("2006-01-02 15:04")) + "\n\n" + translate(u.Lang, hint) + "\n"
		if n.ConsoleURL != "" {
			body += "\n" + strings.TrimSuffix(n.ConsoleURL, "/") + "/account#2fa\n"
		}
		if err := sendMail(ctx, n.Email, to, translate(u.Lang, subject), body); err != nil {
			s.log.Warn("the notice about the second factor was not sent", "user", u.Username, "err", err)
		}
	}()
}
