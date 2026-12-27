package web

import (
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/max-zit/watchzit/internal/auth"
	"github.com/max-zit/watchzit/internal/store"
)

// Step-up: a signed-in user confirms creating an API token with a fresh
// answer, so a stolen or forgotten open session is not enough to get a
// long-lived key. What is asked depends on the account:
//
//   - an authenticator code (once per 30-second step, no replay) when the
//     account has WatchZit's second factor;
//   - otherwise the password: the local one, or the directory password of
//     an Active Directory / LDAP account (the directory checks it);
//   - a single sign-on account without WatchZit's second factor has nothing
//     to type here: it confirms with a sign-in at the identity provider
//     within the last stepUpFresh.
//
// The sign-in protection applies as on the rest of the account page: a
// blocked address or throttled user loses the session (accountLocked),
// every wrong answer counts against the address and the user, and
// stepUpMax wrong answers in one session end it.

// stepUpMax wrong answers in one session end it.
const stepUpMax = 5

// stepUpFresh: how recent a single sign-on must be to confirm.
const stepUpFresh = 10 * time.Minute

// Kinds of confirmation (the account page shows the matching field).
const (
	stepCode     = "code"     // authenticator code
	stepPassword = "password" // the local password
	stepLDAP     = "ldap"     // the directory password
	stepSSO      = "sso"      // a fresh single sign-on
)

// stepKind is what the user confirms with.
func stepKind(u *store.User) string {
	switch {
	case u.TOTPEnabled:
		return stepCode
	case u.Source == store.SourceLocal:
		return stepPassword
	case u.Source == store.SourceLDAP:
		return stepLDAP
	}
	return stepSSO
}

// freshSignIn: the session started within stepUpFresh.
func (s *Server) freshSignIn(r *http.Request) bool { return s.signedInWithin(r, stepUpFresh) }

// signedInWithin: the session started less than d ago.
func (s *Server) signedInWithin(r *http.Request, d time.Duration) bool {
	x := sessionFrom(r)
	return x != nil && s.now().Sub(x.CreatedAt) < d
}

// stepCounter counts wrong confirmations per session in memory. An entry
// lives as long as a session can (stepCountTTL after its last attempt), so
// a busy server never forgets the count of a session that is still open.
type stepCounter struct {
	mu     sync.Mutex
	m      map[string]stepCount
	pruned time.Time
	now    func() time.Time // the clock (tests)
}

type stepCount struct {
	n  int
	at time.Time // the last attempt
}

// stepCountTTL is the longest a session lives (SessionHours is at most 24).
const stepCountTTL = 24 * time.Hour

func (c *stepCounter) clock() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

// prune drops entries of sessions that have ended (at most once a minute).
func (c *stepCounter) prune(now time.Time) {
	if now.Sub(c.pruned) < time.Minute {
		return
	}
	c.pruned = now
	for k, v := range c.m {
		if now.Sub(v.at) > stepCountTTL {
			delete(c.m, k)
		}
	}
}

// reserve counts an attempt before it is checked (so parallel requests of
// one session cannot all be checked first) and returns the count.
func (c *stepCounter) reserve(session string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.clock()
	if c.m == nil {
		c.m = map[string]stepCount{}
	}
	c.prune(now)
	v := c.m[session]
	v.n++
	v.at = now
	c.m[session] = v
	return v.n
}

// release gives back an attempt that was no answer (a server error).
func (c *stepCounter) release(session string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if v, ok := c.m[session]; ok && v.n > 1 {
		v.n--
		c.m[session] = v
	} else {
		delete(c.m, session)
	}
}

func (c *stepCounter) clear(session string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.m, session)
}

var (
	errStepSSO       = uiErr("Confirm with a new single sign-on first: sign in again with single sign-on, then create the token within 10 minutes.")
	errStepDirectory = uiErr("The directory (Active Directory / LDAP) cannot be reached. Try again or ask your administrator.")
	errStepBusy      = uiErr("The server is busy; try again in a moment.")
)

// checked is the outcome of one confirmation.
type checked struct {
	ok      bool
	msg     string // why not
	counted bool   // the guard counted a wrong answer already
	slip    bool   // not a guess (a code used twice, a blocked address): not counted
}

// checkIdentity checks a local or directory password of the user. A uiErr
// means that it could not be checked (not counted).
func (s *Server) checkIdentity(r *http.Request, u *store.User, answer string) (checked, error) {
	wrong := checked{msg: "The password is wrong."}
	ip := clientIP(r)
	if !passwordChecks.take(ip) {
		return checked{}, errStepBusy
	}
	defer passwordChecks.done(ip)
	ctx := r.Context()
	if u.Source == store.SourceLDAP {
		lu, viaLDAP, err := s.ldapSignIn(ctx, u.Username, answer)
		if !viaLDAP {
			return checked{}, errStepDirectory
		}
		if err != nil {
			var ue1 uiErr
			var ue2 *uiError
			if errors.Is(err, errLDAPCredentials) || errors.As(err, &ue1) || errors.As(err, &ue2) {
				return wrong, nil // a wrong password, or the directory no longer lets the user in
			}
			s.log.Warn("directory confirmation failed", "user", u.Username, "err", err)
			return checked{}, errStepDirectory
		}
		if lu.ID != u.ID {
			return wrong, nil
		}
		return checked{ok: true}, nil
	}
	_, err := s.store.CheckPassword(ctx, u.Username, answer)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return wrong, nil
	case errors.Is(err, auth.ErrBusy):
		return checked{}, errStepBusy
	}
	return checked{ok: err == nil}, err
}

// checkStep checks an answer. A uiErr means the answer could not be
// checked (not counted); other errors are server errors.
func (s *Server) checkStep(r *http.Request, u *store.User, reason, answer string) (checked, error) {
	switch stepKind(u) {
	case stepCode:
		return s.checkCode(r, u, reason, answer)
	case stepPassword, stepLDAP:
		return s.checkIdentity(r, u, answer)
	}
	return checked{}, errStepSSO
}

// checkCode checks a code of an authenticator app.
func (s *Server) checkCode(r *http.Request, u *store.User, reason, answer string) (checked, error) {
	res, _, err := s.tryCode(r, u, answer, reason+" confirmation", true)
	return checked{ok: res == codeRight, msg: res.text(), counted: true, slip: res != codeWrong}, err
}

// stepUp asks for the confirmation of a sensitive action and reports
// whether it may go on. Otherwise the request is answered: fail shows the
// reason, or the session has ended and the browser goes to the sign-in.
// reason names the action in the logs.
func (s *Server) stepUp(w http.ResponseWriter, r *http.Request, reason, answer string, fail func(msg string)) bool {
	u := userFrom(r)
	if stepKind(u) == stepSSO {
		if s.freshSignIn(r) {
			return true
		}
		fail(string(errStepSSO))
		return false
	}
	return s.counted(w, r, reason, fail, func() (checked, error) { return s.checkStep(r, u, reason, answer) })
}

// counted runs check with the limit of wrong confirmations of the session:
// an attempt is counted before it is checked, and above the limit nothing
// is checked any more, however many requests come at once. It answers the
// request unless it reports true.
func (s *Server) counted(w http.ResponseWriter, r *http.Request, reason string, fail func(msg string), check func() (checked, error)) bool {
	u, x := userFrom(r), sessionFrom(r)
	if x == nil {
		fail("Sign in again.")
		return false
	}
	end := func() {
		_ = s.store.DeleteSession(r.Context(), x.Hash)
		s.clearSessionCookie(w, r)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
	}
	n := s.steps.reserve(x.Hash)
	if n > stepUpMax {
		end() // (the count stays: requests still under way get nothing either)
		return false
	}
	c, err := check()
	if err != nil {
		s.steps.release(x.Hash)
		var ue uiErr
		if errors.As(err, &ue) {
			fail(string(ue))
			return false
		}
		s.serverError(w, r, err)
		return false
	}
	if c.ok {
		s.steps.clear(x.Hash)
		return true
	}
	if c.slip {
		s.steps.release(x.Hash)
		s.audit(r, "account.confirm.failed", "user:"+u.Username, "wrong confirmation for %s", reason)
		fail(c.msg)
		return false
	}
	if !c.counted {
		s.guard.fail(r.Context(), clientIP(r), u.Username, reason+" confirmation")
	}
	s.audit(r, "account.confirm.failed", "user:"+u.Username, "wrong confirmation for %s", reason)
	if n >= stepUpMax {
		s.audit(r, "session.end", "user:"+u.Username, "session ended after %d wrong confirmations (%s)", stepUpMax, reason)
		end()
		return false
	}
	fail(c.msg)
	return false
}
