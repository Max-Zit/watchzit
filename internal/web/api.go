package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/max-zit/watchzit/internal/store"
)

// REST API (/api/v1): JSON for scripts and other systems. A request signs
// in with a personal API token (Authorization: Bearer wzat_…), never with
// the console's session cookie, so other web sites cannot use it through a
// browser. A token acts with the lower of its own role and its user's
// current role. Failed tokens count like failed sign-ins and block the
// address, except from trusted API clients (Settings → Sign-in and
// security), which get a small per-minute limit instead.

type ctxAPIKey struct{}

func apiError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// apiHandler serves /api/.
func (s *Server) apiHandler() http.Handler {
	mux := http.NewServeMux()
	read := func(pattern string, h http.HandlerFunc) { mux.Handle(pattern, s.apiAuth(store.RoleViewer, h)) }
	write := func(pattern string, h http.HandlerFunc) {
		mux.Handle(pattern, s.apiAuth(store.RoleOperator, s.idempotent(h)))
	}
	mux.Handle("GET /api/v1/zit/info", s.apiInfo())
	read("GET /api/v1/status", s.apiStatus)
	read("GET /api/v1/devices", s.apiDevices)
	read("GET /api/v1/devices/{id}", s.apiDevice)
	read("GET /api/v1/devices/{id}/config-changes", s.apiConfigChanges)
	mux.Handle("GET /api/v1/devices/{id}/port-forwards", s.apiAuth(store.RoleOperator, s.apiPortForwards))
	read("GET /api/v1/series/{id}", s.handleSeries)
	read("GET /api/v1/problems", s.apiProblems)
	write("POST /api/v1/problems/{id}/ack", s.apiProblemAck)
	read("GET /api/v1/maintenance", s.apiMaintenance)
	write("POST /api/v1/maintenance", s.apiMaintenanceCreate)
	write("POST /api/v1/maintenance/{id}/end", s.apiMaintenanceEnd)
	s.apiOpsRoutes(mux)
	s.apiConnectRoutes(mux)
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) { apiError(w, http.StatusNotFound, "unknown API path") })
	return mux
}

// apiBlocked answers a request from an address that has to wait after
// failed tokens; trusted tells whether the address is a trusted API client.
func (s *Server) apiBlocked(w http.ResponseWriter, r *http.Request) (trusted, blocked bool) {
	ctx, ip := r.Context(), clientIP(r)
	trusted = s.trustedAPIClient(ctx, ip)
	if trusted {
		if wait := s.apiFails.wait(ip, s.now()); wait > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
			apiError(w, http.StatusTooManyRequests, "too many failed API tokens from this address; wait a minute")
			return trusted, true
		}
	} else if until := s.guard.blocked(ctx, ip); !until.IsZero() {
		w.Header().Set("Retry-After", strconv.Itoa(int(time.Until(until).Seconds())+1))
		apiError(w, http.StatusTooManyRequests, "too many failed attempts from this address")
		return trusted, true
	}
	return trusted, false
}

// apiAuth checks the address, the token and its role: the request needs
// at least minRole, and the handlers see the user with the token's
// effective role (never more than the token was given).
func (s *Server) apiAuth(minRole string, next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		ctx := r.Context()
		ip := clientIP(r)
		trusted, blocked := s.apiBlocked(w, r)
		if blocked {
			return
		}
		tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok {
			w.Header().Set("WWW-Authenticate", `Bearer`)
			apiError(w, http.StatusUnauthorized, "send an API token: Authorization: Bearer wzat_…")
			return
		}
		u, t, err := s.store.UserByAPIToken(ctx, strings.TrimSpace(tok), ip)
		if errors.Is(err, store.ErrBadToken) || errors.Is(err, store.ErrTokenExpired) {
			code, msg := "invalid_token", "invalid API token"
			if errors.Is(err, store.ErrTokenExpired) {
				code, msg = "expired_token", "the API token has expired"
			}
			w.Header().Set("WWW-Authenticate", `Bearer error="`+code+`"`)
			if trusted {
				s.apiFails.add(ip, s.now())
			} else {
				s.guard.fail(ctx, ip, "", "API token")
			}
			apiError(w, http.StatusUnauthorized, msg)
			return
		}
		if err != nil {
			s.log.Error("API sign-in", "err", err)
			apiError(w, http.StatusInternalServerError, "internal error")
			return
		}
		role := store.EffectiveRole(t.Role, u.Role)
		if !store.RoleAtMost(minRole, role) {
			apiError(w, http.StatusForbidden, "the role of this API token (or of its user) does not allow this")
			return
		}
		if t.Kind == store.TokenAction && !slices.Contains(connectCalls, r.Pattern) {
			apiError(w, http.StatusForbidden, "this token of a FullZit connection may not do this")
			return
		}
		eu := *u
		eu.Role = role
		ctx = context.WithValue(ctx, ctxUser, &eu)
		ctx = context.WithValue(ctx, ctxAPIKey{}, t)
		next(w, r.WithContext(ctx))
	})
}

// ---- Idempotency-Key

// maxIdempotencyKey is the longest Idempotency-Key accepted.
const maxIdempotencyKey = 200

// idempotent lets a client repeat a change safely: with an
// Idempotency-Key header, the first answer is stored for 24 hours per token
// and a retry with the same key and the same request gets it again instead
// of making the change twice. The same key with another request is
// refused with 422; while the first request runs, a retry gets 409.
// Without the header nothing changes.
func (s *Server) idempotent(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		key := r.Header.Get("Idempotency-Key")
		if key == "" {
			next(w, r)
			return
		}
		if len(key) > maxIdempotencyKey || strings.IndexFunc(key, func(c rune) bool { return c < 0x21 || c > 0x7e }) >= 0 {
			apiError(w, http.StatusBadRequest, "the Idempotency-Key must be 1–200 visible ASCII characters")
			return
		}
		t, ok := r.Context().Value(ctxAPIKey{}).(*store.APIToken)
		if !ok {
			next(w, r)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, maxAPIBody+1))
		if err != nil {
			apiError(w, http.StatusBadRequest, "the body cannot be read")
			return
		}
		if len(body) > maxAPIBody {
			apiError(w, http.StatusRequestEntityTooLarge, "the body is too large")
			return
		}
		defer clear(body) // it may hold a password
		r.Body = io.NopCloser(bytes.NewReader(body))
		// keyed: a plain hash would let who reads the database try passwords
		hash := s.store.KeyedHash([]byte(r.Method+"\n"+r.URL.Path+"\n"+r.URL.RawQuery+"\n"), body)
		ctx := r.Context()
		ans, err := s.store.BeginIdempotent(ctx, t.ID, key, hash)
		switch {
		case errors.Is(err, store.ErrIdempotencyMismatch):
			apiError(w, http.StatusUnprocessableEntity, "this Idempotency-Key was already used for another request")
			return
		case errors.Is(err, store.ErrIdempotencyBusy):
			w.Header().Set("Retry-After", "1")
			apiError(w, http.StatusConflict, "a request with this Idempotency-Key is still running; try again")
			return
		case err != nil:
			s.serverError(w, r, err)
			return
		case ans != nil:
			ct := ans.ContentType
			if ct == "" {
				ct = "application/json; charset=utf-8"
			}
			w.Header().Set("Content-Type", ct)
			if ans.Location != "" {
				w.Header().Set("Location", ans.Location)
			}
			w.Header().Set("Idempotent-Replayed", "true")
			w.WriteHeader(ans.Status)
			_, _ = w.Write(ans.Body) // #nosec G705 -- the stored answer of this API, sent with its own Content-Type
			return
		}
		rec := &bufferedResponse{h: http.Header{}}
		ctx = context.WithoutCancel(ctx)
		func() {
			// a panic must not leave the key "running" (every retry would
			// get 409 until it goes stale): forget it, then panic on so the
			// server logs it as usual
			defer func() {
				if p := recover(); p != nil {
					_ = s.store.AbortIdempotent(ctx, t.ID, key)
					panic(p)
				}
			}()
			next(rec, r)
		}()
		if rec.status == 0 {
			rec.status = http.StatusOK
		}
		// a failure on the server's side is not kept: a retry runs again
		if rec.status >= 500 {
			_ = s.store.AbortIdempotent(ctx, t.ID, key)
		} else if err := s.store.FinishIdempotent(ctx, t.ID, key, store.IdempotentAnswer{Status: rec.status, Body: rec.buf.Bytes(),
			ContentType: rec.h.Get("Content-Type"), Location: rec.h.Get("Location")}); err != nil {
			s.log.Error("storing an idempotent answer", "err", err)
			_ = s.store.AbortIdempotent(ctx, t.ID, key)
		}
		for k, v := range rec.h {
			w.Header()[k] = v
		}
		w.WriteHeader(rec.status)
		_, _ = w.Write(rec.buf.Bytes())
	}
}

// maxAPIBody is the largest JSON body the API reads.
const maxAPIBody = 64 << 10

// bufferedResponse keeps an answer to store it before it is sent.
type bufferedResponse struct {
	h      http.Header
	status int
	buf    bytes.Buffer
}

func (b *bufferedResponse) Header() http.Header { return b.h }

func (b *bufferedResponse) WriteHeader(code int) {
	if b.status == 0 {
		b.status = code
	}
}

func (b *bufferedResponse) Write(p []byte) (int, error) {
	if b.status == 0 {
		b.status = http.StatusOK
	}
	return b.buf.Write(p)
}

// apiAudit records an API change, naming the token.
func (s *Server) apiAudit(r *http.Request, action, target, format string, args ...any) {
	name := "-"
	if u := userFrom(r); u != nil {
		name = u.Username
	}
	if t, ok := r.Context().Value(ctxAPIKey{}).(*store.APIToken); ok {
		name += " (API token " + t.Name + ")"
	}
	s.auditAs(r, name, action, target, format, args...)
}

type apiDeviceJSON struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	Address     string    `json:"address"`
	Kind        string    `json:"kind"`
	Group       string    `json:"group,omitempty"`
	Parent      int64     `json:"parent_id,omitempty"`
	Status      string    `json:"status"`
	StatusSince time.Time `json:"status_since"`
	Checks      int       `json:"checks"`
	ChecksDown  int       `json:"checks_down"`
}

func toAPIDevice(d *store.Device) apiDeviceJSON {
	return apiDeviceJSON{ID: d.ID, Name: d.Name, Address: d.Address, Kind: d.Kind, Group: d.Group, Parent: d.Parent, Status: d.Status,
		StatusSince: d.StatusSince, Checks: d.Checks, ChecksDown: d.ChecksDown}
}

func (s *Server) apiStatus(w http.ResponseWriter, r *http.Request) {
	dc, err := s.store.StatusCounts(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	pc, err := s.store.ProblemCounts(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"version": s.Version, "devices": dc, "problems": pc, "time": s.now().UTC()})
}

func (s *Server) apiDevices(w http.ResponseWriter, r *http.Request) {
	f := store.DeviceFilter{Query: r.FormValue("q"), Status: r.FormValue("status")}
	f.GroupID, _ = strconv.ParseInt(r.FormValue("group"), 10, 64)
	if wantsDevicePage(r) {
		s.apiDevicePage(w, r, f)
		return
	}
	ds, err := s.store.Devices(r.Context(), f)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	out := []apiDeviceJSON{}
	for _, d := range ds {
		out = append(out, toAPIDevice(d))
	}
	writeJSON(w, http.StatusOK, out)
}

type apiSeriesJSON struct {
	ID     int32  `json:"id"`
	Metric string `json:"metric"`
	Unit   string `json:"unit,omitempty"`
}

type apiCheckJSON struct {
	ID          int64           `json:"id"`
	Type        string          `json:"type"`
	Name        string          `json:"name"`
	Status      string          `json:"status"`
	StatusSince time.Time       `json:"status_since"`
	LastRun     *time.Time      `json:"last_run,omitempty"`
	LastText    string          `json:"last_text"`
	IntervalS   int             `json:"interval_s"`
	Paused      bool            `json:"paused"`
	Series      []apiSeriesJSON `json:"series"`
}

func (s *Server) apiDevice(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		apiError(w, http.StatusNotFound, "no such device")
		return
	}
	d, err := s.store.DeviceByID(r.Context(), id)
	if err != nil {
		apiError(w, http.StatusNotFound, "no such device")
		return
	}
	cs, err := s.store.DeviceChecks(r.Context(), id)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	inv, err := s.apiInventories(r.Context(), id)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	out := struct {
		apiDeviceJSON
		apiInventoryJSON
		CheckList []apiCheckJSON `json:"check_list"`
	}{apiDeviceJSON: toAPIDevice(d), apiInventoryJSON: inv[id], CheckList: []apiCheckJSON{}}
	for _, c := range cs {
		cj := apiCheckJSON{ID: c.ID, Type: c.Type, Name: c.Name, Status: c.Status, StatusSince: c.StatusSince, LastRun: c.LastRun, LastText: c.LastText,
			IntervalS: c.IntervalS, Paused: c.Paused, Series: []apiSeriesJSON{}}
		for _, sr := range c.Series {
			cj.Series = append(cj.Series, apiSeriesJSON{ID: sr.ID, Metric: sr.Metric, Unit: sr.Unit})
		}
		out.CheckList = append(out.CheckList, cj)
	}
	writeJSON(w, http.StatusOK, out)
}

type apiProblemJSON struct {
	ID         int64      `json:"id"`
	Severity   string     `json:"severity"`
	Title      string     `json:"title"`
	Detail     string     `json:"detail"`
	DeviceID   int64      `json:"device_id"`
	Device     string     `json:"device"`
	CheckID    int64      `json:"check_id,omitempty"`
	StartedAt  time.Time  `json:"started_at"`
	ResolvedAt *time.Time `json:"resolved_at,omitempty"`
	Suppressed string     `json:"suppressed,omitempty"`
	AckAt      *time.Time `json:"ack_at,omitempty"`
	AckBy      string     `json:"ack_by,omitempty"`
	AckNote    string     `json:"ack_note,omitempty"`
}

func (s *Server) apiProblems(w http.ResponseWriter, r *http.Request) {
	f := store.ProblemFilter{Open: r.FormValue("view") != "history", Suppressed: r.FormValue("suppressed") == "1", Severity: r.FormValue("severity"),
		Since: s.now().AddDate(0, 0, -30), Limit: 1000}
	f.DeviceID, _ = strconv.ParseInt(r.FormValue("device"), 10, 64)
	if store.SeverityRank(f.Severity) < 0 {
		f.Severity = ""
	}
	ps, err := s.store.Problems(r.Context(), f)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	out := []apiProblemJSON{}
	for _, p := range ps {
		out = append(out, apiProblemJSON{ID: p.ID, Severity: p.Severity, Title: p.Title, Detail: p.Detail, DeviceID: p.DeviceID, Device: p.Device,
			CheckID: p.CheckID, StartedAt: p.StartedAt, ResolvedAt: p.ResolvedAt, Suppressed: p.Suppressed, AckAt: p.AckAt, AckBy: p.AckBy, AckNote: p.AckNote})
	}
	writeJSON(w, http.StatusOK, out)
}

// readJSON decodes a small JSON body.
func readJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil && !errors.Is(err, io.EOF) {
		return errors.New("the body is not the expected JSON: " + err.Error())
	}
	return nil
}

func (s *Server) apiProblemAck(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		apiError(w, http.StatusNotFound, "no such problem")
		return
	}
	var in struct {
		Note string `json:"note"`
	}
	if err := readJSON(r, &in); err != nil {
		apiError(w, http.StatusBadRequest, err.Error())
		return
	}
	p, err := s.store.ProblemByID(r.Context(), id)
	if err != nil {
		apiError(w, http.StatusNotFound, "no such problem")
		return
	}
	if err := s.store.AckProblem(r.Context(), id, userFrom(r).Username, in.Note); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			apiError(w, http.StatusConflict, "the problem is already resolved")
			return
		}
		apiError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.apiAudit(r, "problem.ack", "device:"+strconv.FormatInt(p.DeviceID, 10), "problem #%d %q on %s acknowledged: %s", p.ID, p.Title, p.Device, in.Note)
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "acknowledged": true})
}

type apiMaintenanceJSON struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	StartsAt  time.Time `json:"starts_at"`
	EndsAt    time.Time `json:"ends_at"`
	DeviceIDs []int64   `json:"device_ids"`
	GroupIDs  []int64   `json:"group_ids"`
	CreatedBy string    `json:"created_by,omitempty"`
}

func (s *Server) apiMaintenance(w http.ResponseWriter, r *http.Request) {
	ms, err := s.store.Maintenances(r.Context(), s.now().AddDate(0, 0, -7))
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	out := []apiMaintenanceJSON{}
	for _, m := range ms {
		out = append(out, apiMaintenanceJSON{ID: m.ID, Name: m.Name, StartsAt: m.StartsAt, EndsAt: m.EndsAt, DeviceIDs: m.DeviceIDs, GroupIDs: m.GroupIDs, CreatedBy: m.CreatedBy})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) apiMaintenanceCreate(w http.ResponseWriter, r *http.Request) {
	var in apiMaintenanceJSON
	if err := readJSON(r, &in); err != nil {
		apiError(w, http.StatusBadRequest, err.Error())
		return
	}
	if in.StartsAt.IsZero() {
		in.StartsAt = s.now()
	}
	if !in.EndsAt.After(s.now()) {
		apiError(w, http.StatusBadRequest, "ends_at must be in the future (RFC 3339, e.g. 2026-11-01T22:00:00+01:00)")
		return
	}
	id, err := s.store.CreateMaintenance(r.Context(), store.Maintenance{Name: in.Name, StartsAt: in.StartsAt, EndsAt: in.EndsAt,
		DeviceIDs: in.DeviceIDs, GroupIDs: in.GroupIDs, CreatedBy: userFrom(r).Username + " (API)"})
	if err != nil {
		apiError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.apiAudit(r, "maintenance.create", "maintenance:"+strconv.FormatInt(id, 10), "maintenance %q %s – %s, devices %v, groups %v", in.Name,
		in.StartsAt.Format(time.RFC3339), in.EndsAt.Format(time.RFC3339), in.DeviceIDs, in.GroupIDs)
	s.kickAlerts()
	writeJSON(w, http.StatusCreated, map[string]int64{"id": id})
}

// apiMaintenanceEnd ends a running one-time window now. Ending one that
// has already ended gives the same answer, so a retry is harmless.
func (s *Server) apiMaintenanceEnd(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		apiError(w, http.StatusNotFound, "no such maintenance window")
		return
	}
	m, ended, err := s.store.EndMaintenanceNow(r.Context(), id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		apiError(w, http.StatusNotFound, "no such maintenance window")
		return
	case errors.Is(err, store.ErrMaintenanceNotRunning):
		apiError(w, http.StatusConflict, err.Error())
		return
	case err != nil:
		s.serverError(w, r, err)
		return
	}
	if ended {
		s.apiAudit(r, "maintenance.end", "maintenance:"+strconv.FormatInt(id, 10), "maintenance %q ended at %s", m.Name, m.EndsAt.Format(time.RFC3339))
		s.kickAlerts()
	}
	writeJSON(w, http.StatusOK, apiMaintenanceJSON{ID: m.ID, Name: m.Name, StartsAt: m.StartsAt, EndsAt: m.EndsAt, DeviceIDs: m.DeviceIDs, GroupIDs: m.GroupIDs, CreatedBy: m.CreatedBy})
}

// ---- tokens on the account page

// handleAPITokenCreate makes a token after the user confirmed it with a
// fresh second factor (see stepUp).
func (s *Server) handleAPITokenCreate(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	if s.accountLocked(w, r) {
		return
	}
	name, role, days, ops := r.FormValue("name"), r.FormValue("role"), formInt(r, "days"), r.FormValue("ops") == "1"
	fail := func(msg string) { s.showAccount(w, r, http.StatusBadRequest, &accountData{}, msg) }
	if err := s.store.CheckAPIToken(r.Context(), u.ID, name, role, days); err != nil {
		fail(storeErr(err))
		return
	}
	if ops && !store.CanOps(role) {
		fail(store.ErrOpsRole.Error())
		return
	}
	if !s.stepUp(w, r, "API token", r.FormValue("confirm"), fail) {
		return
	}
	extra := ""
	if ops {
		extra = ", may start network actions"
	}
	id, tok, err := s.store.CreateSessionToken(r.Context(), sessionFrom(r).Hash, u.ID, name, role, ops, days)
	if errors.Is(err, store.ErrNotFound) { // signed out or reset while confirming
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if err != nil {
		fail(storeErr(err))
		return
	}
	if role == "" {
		role = store.RoleViewer
	}
	s.audit(r, "api.token.create", "user:"+strconv.FormatInt(u.ID, 10), "API token #%d %q created with role %s%s, valid %d days (0 = no limit), confirmed by %s",
		id, name, role, extra, days, stepKind(u))
	s.showAccount(w, r, http.StatusOK, &accountData{NewToken: tok}, "")
}

func (s *Server) handleAPITokenDelete(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	id, ok := pathID(r, "id")
	if !ok {
		s.notFound(w, r)
		return
	}
	name, err := s.store.DeleteAPIToken(r.Context(), u.ID, id)
	if err != nil {
		s.notFound(w, r)
		return
	}
	s.audit(r, "api.token.delete", "user:"+strconv.FormatInt(u.ID, 10), "API token #%d %q revoked", id, name)
	s.redirect(w, r, "/account#api", "API token revoked.")
}

// handleUserTokenRevoke: an administrator revokes a token of a user.
func (s *Server) handleUserTokenRevoke(w http.ResponseWriter, r *http.Request) {
	u := s.loadUser(w, r)
	if u == nil {
		return
	}
	id, ok := pathID(r, "tid")
	if !ok {
		s.notFound(w, r)
		return
	}
	name, err := s.store.DeleteAPIToken(r.Context(), u.ID, id)
	if err != nil {
		s.notFound(w, r)
		return
	}
	s.audit(r, "api.token.revoke", "user:"+u.Username, "API token #%d %q of %s revoked by an administrator", id, name, u.Username)
	s.redirect(w, r, "/users/"+strconv.FormatInt(u.ID, 10)+"#tokens", "API token revoked.")
}
