package web

import (
	"context"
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

// checkTOTP verifies an authenticator code and uses up its time step, so
// the same code never works twice.
func (s *Server) checkTOTP(ctx context.Context, u *store.User, code string) (bool, error) {
	tf, err := s.store.GetTwoFactor(ctx, u.ID)
	if err != nil {
		return false, err
	}
	if !tf.Enabled {
		return false, nil
	}
	step, ok := auth.TOTPVerify(tf.Secret, code, s.now(), tf.LastStep)
	if ok {
		ok, _ = s.store.UseTOTPStep(ctx, u.ID, step)
	}
	return ok, nil
}

// checkStep checks an answer. A uiErr means the answer could not be
// checked (not counted); other errors are server errors.
func (s *Server) checkStep(r *http.Request, u *store.User, answer string) (bool, error) {
	ctx := r.Context()
	switch stepKind(u) {
	case stepCode:
		return s.checkTOTP(ctx, u, answer)
	case stepPassword:
		_, err := s.store.CheckPassword(ctx, u.Username, answer)
		if errors.Is(err, store.ErrNotFound) {
			return false, nil
		}
		if errors.Is(err, auth.ErrBusy) {
			return false, errStepBusy
		}
		return err == nil, err
	case stepLDAP:
		lu, viaLDAP, err := s.ldapSignIn(ctx, u.Username, answer)
		if !viaLDAP {
			return false, errStepDirectory
		}
		if err != nil {
			var ue1 uiErr
			var ue2 *uiError
			if errors.Is(err, errLDAPCredentials) || errors.As(err, &ue1) || errors.As(err, &ue2) {
				return false, nil // a wrong password, or the directory no longer lets the user in
			}
			s.log.Warn("directory confirmation failed", "user", u.Username, "err", err)
			return false, errStepDirectory
		}
		return lu.ID == u.ID, nil
	}
	return false, errStepSSO
}

// stepUp asks for the confirmation of a sensitive action and reports
// whether it may go on. Otherwise the request is answered: fail shows the
// reason, or the session has ended and the browser goes to the sign-in.
// reason names the action in the logs.
func (s *Server) stepUp(w http.ResponseWriter, r *http.Request, reason, answer string, fail func(msg string)) bool {
	u, x := userFrom(r), sessionFrom(r)
	if x == nil {
		fail("Sign in again.")
		return false
	}
	if stepKind(u) == stepSSO {
		if s.freshSignIn(r) {
			return true
		}
		fail(string(errStepSSO))
		return false
	}
	n := s.steps.reserve(x.Hash)
	ok, err := s.checkStep(r, u, answer)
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
	if ok {
		s.steps.clear(x.Hash)
		return true
	}
	ip := clientIP(r)
	s.guard.fail(r.Context(), ip, u.Username, reason+" confirmation")
	s.audit(r, "account.confirm.failed", "user:"+u.Username, "wrong confirmation for %s", reason)
	if n >= stepUpMax {
		_ = s.store.DeleteSession(r.Context(), x.Hash)
		s.steps.clear(x.Hash)
		s.audit(r, "session.end", "user:"+u.Username, "session ended after %d wrong confirmations (%s)", stepUpMax, reason)
		s.clearSessionCookie(w, r)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return false
	}
	switch stepKind(u) {
	case stepCode:
		fail("The code is wrong or was already used.")
	default:
		fail("The password is wrong.")
	}
	return false
}
