package web

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/max-zit/watchzit/internal/auth"
	"github.com/max-zit/watchzit/internal/store"
)

type usersData struct {
	Users    []*store.User // active
	Disabled []*store.User
	Form     store.NewUser
}

func (s *Server) handleUsers(w http.ResponseWriter, r *http.Request) {
	s.showUsers(w, r, http.StatusOK, &usersData{Form: store.NewUser{Role: store.RoleOperator}}, "")
}

func (s *Server) showUsers(w http.ResponseWriter, r *http.Request, status int, d *usersData, errMsg string) {
	all, err := s.store.Users(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	d.Users, d.Disabled = nil, nil
	for _, u := range all {
		if u.Disabled {
			d.Disabled = append(d.Disabled, u)
		} else {
			d.Users = append(d.Users, u)
		}
	}
	p := &Page{Title: "Users", Nav: "users", Data: d}
	if errMsg != "" {
		p.Error = translate(s.lang(r, userFrom(r)), errMsg)
	}
	s.render(w, r, status, "users", p)
}

func (s *Server) handleUserCreate(w http.ResponseWriter, r *http.Request) {
	n := store.NewUser{
		Username: r.FormValue("username"), DisplayName: r.FormValue("display_name"), Password: r.FormValue("password"),
		Role:               r.FormValue("role"),
		MustChangePassword: true,
	}
	u, err := s.store.CreateUser(r.Context(), n)
	if err != nil {
		n.Password = ""
		s.showUsers(w, r, http.StatusBadRequest, &usersData{Form: n}, storeErr(err))
		return
	}
	s.audit(r, "user.create", "user:"+u.Username, "created user %q with role %s", u.Username, u.Role)
	s.redirect(w, r, "/users/"+strconv.FormatInt(u.ID, 10), "User created. Give them the password; they must change it and set up two-factor sign-in at the first sign-in.")
}

type userData struct {
	U      *store.User
	Self   bool
	Tokens []store.APIToken
}

func (s *Server) loadUser(w http.ResponseWriter, r *http.Request) *store.User {
	id, ok := pathID(r, "id")
	if !ok {
		s.notFound(w, r)
		return nil
	}
	u, err := s.store.UserByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return nil
	}
	if err != nil {
		s.serverError(w, r, err)
		return nil
	}
	return u
}

func (s *Server) handleUser(w http.ResponseWriter, r *http.Request) {
	if u := s.loadUser(w, r); u != nil {
		s.showUser(w, r, http.StatusOK, u, "")
	}
}

func (s *Server) showUser(w http.ResponseWriter, r *http.Request, status int, u *store.User, errMsg string) {
	tokens, err := s.store.APITokens(r.Context(), u.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	p := &Page{Title: u.Username, Nav: "users", Data: &userData{U: u, Self: u.ID == userFrom(r).ID, Tokens: tokens}}
	if errMsg != "" {
		p.Error = translate(s.lang(r, userFrom(r)), errMsg)
	}
	s.render(w, r, status, "user", p)
}

func (s *Server) handleUserUpdate(w http.ResponseWriter, r *http.Request) {
	u := s.loadUser(w, r)
	if u == nil {
		return
	}
	role, disabled := r.FormValue("role"), r.FormValue("disabled") == "1"
	if u.ID == userFrom(r).ID {
		disabled = false
	}
	if err := s.store.UpdateUser(r.Context(), u.ID, r.FormValue("display_name"), role, disabled); err != nil {
		s.showUser(w, r, http.StatusBadRequest, u, storeErr(err))
		return
	}
	if disabled && !u.Disabled {
		s.audit(r, "user.update", "user:"+u.Username, "role %s, disabled; the user's sessions and API tokens ended", role)
	} else {
		s.audit(r, "user.update", "user:"+u.Username, "role %s, disabled %v", role, disabled)
	}
	s.redirect(w, r, "/users/"+strconv.FormatInt(u.ID, 10), "Saved.")
}

func (s *Server) handleUserPassword(w http.ResponseWriter, r *http.Request) {
	u := s.loadUser(w, r)
	if u == nil {
		return
	}
	if u.Source != store.SourceLocal {
		s.showUser(w, r, http.StatusBadRequest, u, "This account signs in through the directory or single sign-on; its password is set there.")
		return
	}
	if err := s.store.SetPassword(r.Context(), u.ID, r.FormValue("password"), true, ""); err != nil {
		s.showUser(w, r, http.StatusBadRequest, u, storeErr(err))
		return
	}
	s.guard.forgetCodes(u.Username)
	s.audit(r, "user.password", "user:"+u.Username, "password set by an administrator; all sessions and API tokens of the user ended")
	s.redirect(w, r, "/users/"+strconv.FormatInt(u.ID, 10), "Password set. The user must change it at the next sign-in; the user's sessions and API tokens no longer work.")
}

func (s *Server) handleUserReset2FA(w http.ResponseWriter, r *http.Request) {
	u := s.loadUser(w, r)
	if u == nil {
		return
	}
	if u.ID == userFrom(r).ID {
		s.showUser(w, r, http.StatusBadRequest, u, "You cannot reset your own two-factor sign-in; ask another administrator.")
		return
	}
	if err := s.store.ResetTwoFactor(r.Context(), u.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.guard.forgetCodes(u.Username)
	s.audit(r, "2fa.reset", "user:"+u.Username, "two-factor sign-in reset by an administrator; the user's sessions and API tokens ended")
	s.redirect(w, r, "/users/"+strconv.FormatInt(u.ID, 10), "Two-factor sign-in reset. The user sets it up again at the next sign-in; the user's sessions and API tokens no longer work.")
}

// handleUserUnlink forgets which identity of the single sign-on provider
// the account belongs to (the person got a new one there): the next sign-in
// with its user name links it again.
func (s *Server) handleUserUnlink(w http.ResponseWriter, r *http.Request) {
	u := s.loadUser(w, r)
	if u == nil {
		return
	}
	to := "/users/" + strconv.FormatInt(u.ID, 10)
	err := s.store.UnlinkIdentity(r.Context(), u.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.serverError(w, r, err)
		return
	}
	if err == nil {
		s.audit(r, "user.unlink", "user:"+u.Username, "link to the identity of the single sign-on provider removed")
	}
	s.redirect(w, r, to, "Link removed. The next single sign-on with this user name belongs to this account.")
}

// ---- own account

type accountData struct {
	Sessions []store.Session
	Current  string
	Codes    []string
	Tokens   []store.APIToken
	NewToken string // shown once after it is created
	// the second factor
	Factors  store.TwoFactor
	Keys     []store.SecurityKey
	KeysOK   bool // this address has a name, as security keys need
	MaxApps  int
	MaxKeys  int
	HomeMaps []homeChoice
	HomeDash []homeChoice
	// a new token: what confirms it (stepCode, stepPassword, stepLDAP,
	// stepSSO), whether a single sign-on is fresh enough, the roles it may
	// get and its longest validity (0 = no limit allowed)
	Confirm  string
	SSOFresh bool
	Roles    []string
	MaxDays  int
}

func (s *Server) handleAccount(w http.ResponseWriter, r *http.Request) {
	s.showAccount(w, r, http.StatusOK, &accountData{}, "")
}

func (s *Server) showAccount(w http.ResponseWriter, r *http.Request, status int, d *accountData, errMsg string) {
	u := userFrom(r)
	list, err := s.store.UserSessions(r.Context(), u.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	d.Sessions, d.Current = list, sessionFrom(r).Hash
	if d.Tokens, err = s.store.APITokens(r.Context(), u.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	if d.Factors, err = s.store.GetTwoFactor(r.Context(), u.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	if d.Keys, err = s.store.SecurityKeys(r.Context(), u.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	d.KeysOK, d.MaxApps, d.MaxKeys = keysPossible(r), store.MaxAuthenticators, store.MaxSecurityKeys
	d.HomeMaps, d.HomeDash = s.homeChoices(r)
	d.Confirm, d.SSOFresh, d.MaxDays = stepKind(u), s.freshSignIn(r), 3650
	if u.Source != store.SourceLocal {
		d.MaxDays = store.MaxDirectoryTokenDays
	}
	for _, role := range []string{store.RoleViewer, store.RoleOperator, store.RoleAdmin} {
		if store.RoleAtMost(role, u.Role) {
			d.Roles = append(d.Roles, role)
		}
	}
	p := &Page{Title: "My account", Nav: "account", Data: d}
	if errMsg != "" {
		p.Error = translate(s.lang(r, u), errMsg)
	}
	s.render(w, r, status, "account", p)
}

// accountLocked: the current password and the authenticator code are
// guessed here as at sign-in, so the same stop applies: a blocked address or
// a user with too many failures loses the session (a stolen session or a
// forgotten open browser cannot keep trying).
func (s *Server) accountLocked(w http.ResponseWriter, r *http.Request) bool {
	if until := s.guard.blocked(r.Context(), clientIP(r)); until.IsZero() && !s.guard.userThrottled(userFrom(r).Username) {
		return false
	}
	if x := sessionFrom(r); x != nil {
		_ = s.store.DeleteSession(r.Context(), x.Hash)
	}
	s.clearSessionCookie(w, r)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
	return true
}

func (s *Server) handleAccountPassword(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	if s.accountLocked(w, r) {
		return
	}
	if u.Source != store.SourceLocal {
		s.showAccount(w, r, http.StatusBadRequest, &accountData{}, "You sign in with your directory account; change its password there.")
		return
	}
	fail := func(msg string) { s.showAccount(w, r, http.StatusBadRequest, &accountData{}, msg) }
	if !s.counted(w, r, "password change", fail, func() (checked, error) {
		c, err := s.checkIdentity(r, u, r.FormValue("current"))
		c.msg = "The current password is wrong."
		return c, err
	}) {
		return
	}
	if r.FormValue("password") != r.FormValue("password2") {
		s.showAccount(w, r, http.StatusBadRequest, &accountData{}, "The passwords do not match.")
		return
	}
	if r.FormValue("password") == r.FormValue("current") {
		s.showAccount(w, r, http.StatusBadRequest, &accountData{}, "The new password must be different.")
		return
	}
	err := s.store.SetPassword(r.Context(), u.ID, r.FormValue("password"), false, sessionFrom(r).Hash)
	if errors.Is(err, store.ErrNotFound) { // reset meanwhile
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if err != nil {
		s.showAccount(w, r, http.StatusBadRequest, &accountData{}, storeErr(err))
		return
	}
	s.guard.forgetCodes(u.Username)
	s.audit(r, "account.password", "user:"+u.Username, "password changed; other sessions ended")
	s.redirect(w, r, "/account", "Password changed. Your other sessions were signed out.")
}

// handleAccountRecovery makes new recovery codes; it needs a current
// authenticator code, so a forgotten open browser is not enough.
func (s *Server) handleAccountRecovery(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	if s.accountLocked(w, r) {
		return
	}
	fail := func(msg string) { s.showAccount(w, r, http.StatusBadRequest, &accountData{}, msg) }
	if !s.counted(w, r, "recovery codes", fail, func() (checked, error) {
		return s.checkCode(r, u, "recovery codes", r.FormValue("code"))
	}) {
		return
	}
	plain, hashed := auth.NewRecoveryCodes()
	err := s.store.SetRecoveryCodes(r.Context(), u.ID, sessionFrom(r).Hash, hashed)
	if errors.Is(err, store.ErrNotFound) { // reset meanwhile
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "2fa.recovery", "user:"+u.Username, "new recovery codes made; the old ones no longer work")
	s.showAccount(w, r, http.StatusOK, &accountData{Codes: plain}, "")
}

func (s *Server) handleAccountSignout(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	list, err := s.store.UserSessions(r.Context(), u.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	cur := sessionFrom(r).Hash
	n := 0
	for _, x := range list {
		if x.Hash != cur {
			_ = s.store.DeleteSession(r.Context(), x.Hash)
			n++
		}
	}
	s.audit(r, "account.signout", "user:"+u.Username, "signed out %d other sessions", n)
	s.redirect(w, r, "/account", "Your other sessions were signed out.")
}

// userTable is the argument of the usertable template.
type userTable struct {
	P     *Page
	Users []*store.User
}

func init() {
	funcs["userTable"] = func(p *Page, us []*store.User) userTable { return userTable{P: p, Users: us} }
}
