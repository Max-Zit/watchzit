package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/max-zit/watchzit/internal/cfgbackup"
	"github.com/max-zit/watchzit/internal/netops"
	"github.com/max-zit/watchzit/internal/safe"
	"github.com/max-zit/watchzit/internal/store"
)

// Network actions over the REST API: a fixed list of changes on MikroTik
// and Cisco IOS devices (internal/netops). They are off until an
// administrator allows them in the settings and on the device, and need a
// token made for them. Everything is checked when the request comes in and
// again right before the change; what is not clear is refused.

// FeatureOpsWrite is the name of network actions in a list of features.
const FeatureOpsWrite = "ops.write"

const settingNetOps = "net_ops"

// NetOpsSettings: whether the API may start network actions at all.
type NetOpsSettings struct {
	Enabled bool `json:"enabled"`
}

// NetOpsAllowed is the console's own switch (off when it cannot be read).
func (s *Server) NetOpsAllowed(ctx context.Context) bool {
	var x NetOpsSettings
	return s.store.GetSetting(ctx, settingNetOps, &x) == nil && x.Enabled
}

// opsPerHour limits the actions of the whole console.
const opsPerHour = 20

// NetOpsTiming are the waits of an action (tests shorten them).
var NetOpsTiming = netops.DefaultTiming

// apiOpsRoutes adds the routes of network actions.
func (s *Server) apiOpsRoutes(mux *http.ServeMux) {
	mux.Handle("POST /api/v1/devices/{id}/ops", s.apiAuth(store.RoleOperator, s.opsToken(s.idempotent(s.apiOpCreate))))
	mux.Handle("GET /api/v1/devices/{id}/ops", s.apiAuth(store.RoleOperator, s.apiDeviceOps))
	mux.Handle("GET /api/v1/ops/{id}", s.apiAuth(store.RoleOperator, s.apiOp))
}

func opError(w http.ResponseWriter, r *opRefusal) {
	writeJSON(w, r.status, map[string]string{"error": r.msg, "code": r.code})
}

// opsToken lets only tokens with the network action permission through, and
// only requests with an Idempotency-Key.
func (s *Server) opsToken(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if t, ok := r.Context().Value(ctxAPIKey{}).(*store.APIToken); !ok || !t.Ops {
			opError(w, refuse(http.StatusForbidden, "token_ops", "this API token may not start network actions; make a token with that permission"))
			return
		}
		if r.Header.Get("Idempotency-Key") == "" {
			opError(w, refuse(http.StatusBadRequest, "idempotency_key", "network actions need an Idempotency-Key header"))
			return
		}
		next(w, r)
	}
}

type opRequest struct {
	Op         string            `json:"op"`
	Params     store.NetOpParams `json:"params"`
	Credential *struct {
		Username string `json:"username"`
		Password string `json:"password"`
	} `json:"credential"`
}

// errOpBody never quotes the body: it may hold a password.
var errOpBody = refuse(http.StatusBadRequest, "body", `the body must be {"op": "…", "params": {"port": "…" or "version": "…"}, "credential": {"username": "…", "password": "…"}}; params and credential only when needed`)

func readOp(r *http.Request) (*opRequest, *opRefusal) {
	in := &opRequest{}
	dec := json.NewDecoder(io.LimitReader(r.Body, maxAPIBody))
	dec.DisallowUnknownFields()
	if dec.Decode(in) != nil {
		return nil, errOpBody
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errOpBody
	}
	bad := func(code, msg string) (*opRequest, *opRefusal) { return nil, refuse(http.StatusBadRequest, code, msg) }
	if !slices.Contains(netops.Ops, in.Op) {
		return bad("op", "op must be one of "+strings.Join(netops.Ops, ", "))
	}
	port := in.Op == netops.PortDisable || in.Op == netops.PortEnable
	switch {
	case port && in.Params.Port == "":
		return bad("params", "params.port is missing: the exact name of the port")
	case !port && in.Params.Port != "", in.Op != netops.Firmware && in.Params.Version != "":
		return bad("params", "this action does not take these params")
	case in.Params.Version != "" && !netops.ValidVersion(in.Params.Version):
		return bad("params", "params.version is not a RouterOS version such as 7.16.2")
	}
	if c := in.Credential; c != nil {
		switch {
		case in.Op == netops.Backup:
			return bad("credential", "config.backup_now uses the login of the configuration backup; send no credential")
		case c.Username == "" || c.Password == "" || len(c.Username) > 100 || len(c.Password) > 500 || strings.IndexFunc(c.Username+c.Password, unicode.IsControl) >= 0:
			return bad("credential", "credential needs a username (up to 100 characters) and a password (up to 500)")
		}
	}
	return in, nil
}

// opPlan is what an action works with.
type opPlan struct {
	d   *store.Device
	b   *store.DeviceBackup
	acc *store.DeviceOps
}

// checkOp checks everything that can be checked without the device. The
// error is an *opRefusal, or something is wrong with the server.
func (s *Server) checkOp(ctx context.Context, dev int64, op string, p store.NetOpParams, ownLogin bool) (*opPlan, error) {
	if !s.NetOpsAllowed(ctx) {
		return nil, refuse(http.StatusForbidden, "ops_off", "network actions from the API are switched off in this console (Settings → Sign-in and security)")
	}
	d, err := s.store.DeviceByID(ctx, dev)
	if errors.Is(err, store.ErrNotFound) {
		return nil, refuse(http.StatusNotFound, "device", "no such device")
	}
	if err != nil {
		return nil, err
	}
	acc, err := s.store.DeviceOpsOf(ctx, dev)
	if err != nil {
		return nil, err
	}
	no := func(code, msg string) (*opPlan, error) { return nil, refuse(http.StatusConflict, code, msg) }
	switch {
	case !acc.Allowed:
		return nil, refuse(http.StatusForbidden, "device_off", "network actions are not allowed on this device; an administrator allows them on its page")
	case d.CollectorID != 0:
		return no("collector", "the device is monitored by a remote collector; network actions work only from the console itself")
	case d.Paused:
		return no("paused", "the device is paused")
	case op == netops.APReboot && d.Kind != "accesspoint":
		return no("not_ap", "this device is not an access point; use device.reboot")
	}
	b, err := s.store.DeviceBackupOf(ctx, dev)
	if errors.Is(err, store.ErrNotFound) {
		return no("no_backup", "the device has no configuration backup; set it up first, every action starts with a backup")
	}
	if err != nil {
		return nil, err
	}
	switch {
	case !b.Enabled:
		return no("no_backup", "the configuration backup of the device is switched off")
	case !netops.Supports(b.Method, op):
		return no("vendor", "this action does not exist for this device: network actions work on MikroTik RouterOS and Cisco IOS (firmware.update only on MikroTik)")
	case b.HostKey == "":
		return no("host_key", "the SSH host key of the device is not known yet; run a configuration backup first")
	case op != netops.Backup && !ownLogin && (acc.User == "" || !acc.HasSecret):
		return no("no_login", "there is no login for network actions: save one on the device page or send a credential")
	}
	switch op {
	case netops.PortEnable:
		ifs, err := s.store.Interfaces(ctx, dev)
		if err != nil {
			return nil, err
		}
		if _, ref := opsPort(b.Method, ifs, p.Port); ref != nil {
			return nil, ref
		}
	case netops.PortDisable:
		if err := s.portMayGoOff(ctx, d, b, p.Port, nil); err != nil {
			return nil, err
		}
	}
	return &opPlan{d, b, acc}, nil
}

func opTarget(id int64) string { return "device:" + strconv.FormatInt(id, 10) }

// opWhat names an action and its parameter.
func opWhat(op string, p store.NetOpParams) string {
	switch {
	case p.Port != "":
		return op + " " + strconv.QuoteToASCII(clipText(p.Port, 80))
	case p.Version != "":
		return op + " " + p.Version
	}
	return op
}

func (s *Server) apiOpCreate(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, ok := pathID(r, "id")
	if !ok {
		opError(w, refuse(http.StatusNotFound, "device", "no such device"))
		return
	}
	in, ref := readOp(r)
	if ref != nil {
		opError(w, ref)
		return
	}
	refused := func(ref *opRefusal) {
		s.apiAudit(r, "net.op.refused", opTarget(id), "%s refused: %s", opWhat(in.Op, in.Params), ref.msg)
		opError(w, ref)
	}
	plan, err := s.checkOp(ctx, id, in.Op, in.Params, in.Credential != nil)
	if errors.As(err, &ref) {
		refused(ref)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if s.life.Err() != nil || s.restartPending() {
		opError(w, refuse(http.StatusServiceUnavailable, "stopping", "the server is stopping or about to restart"))
		return
	}
	t, _ := ctx.Value(ctxAPIKey{}).(*store.APIToken)
	op, again, err := s.store.CreateNetOp(ctx, store.NetOp{DeviceID: id, Device: plan.d.Name, Op: in.Op, Params: in.Params, OwnLogin: in.Credential != nil,
		User: userFrom(r).Username, TokenID: t.ID, Token: t.Name, IP: clientIP(r), Key: r.Header.Get("Idempotency-Key"), HostKey: plan.b.HostKey}, opsPerHour)
	switch {
	case errors.Is(err, store.ErrOpBusy):
		refused(refuse(http.StatusConflict, "busy", "another action is running on this device (or on another entry of the same machine)"))
		return
	case errors.Is(err, store.ErrOpLimit):
		w.Header().Set("Retry-After", "600")
		refused(refuse(http.StatusTooManyRequests, "limit", "the console starts at most "+strconv.Itoa(opsPerHour)+" network actions an hour"))
		return
	case err != nil:
		s.serverError(w, r, err)
		return
	}
	if !again {
		login := "the saved login"
		var user string
		var pw []byte
		if in.Op == netops.Backup {
			login = "the backup login"
		} else if c := in.Credential; c != nil {
			login = "the login sent with the request"
			user, pw = c.Username, []byte(c.Password)
			c.Password = ""
		}
		s.apiAudit(r, "net.op", opTarget(id), "action #%d on %s: %s, with %s", op.ID, plan.d.Name, opWhat(op.Op, op.Params), login)
		s.wg.Add(1)
		go s.runOp(op, user, pw)
	}
	w.Header().Set("Location", "/api/v1/ops/"+strconv.FormatInt(op.ID, 10))
	writeJSON(w, http.StatusAccepted, toAPIOp(op))
}

type apiOpJSON struct {
	ID         int64             `json:"id"`
	DeviceID   int64             `json:"device_id"`
	Device     string            `json:"device"`
	Op         string            `json:"op"`
	Params     store.NetOpParams `json:"params"`
	Status     string            `json:"status"`
	Result     string            `json:"result"`
	Reverted   bool              `json:"reverted"`
	OnDevice   string            `json:"may_be_left_on_device,omitempty"`
	Log        []store.NetOpLine `json:"log"`
	By         string            `json:"requested_by"`
	Token      string            `json:"token"`
	CreatedAt  time.Time         `json:"created_at"`
	StartedAt  *time.Time        `json:"started_at,omitempty"`
	FinishedAt *time.Time        `json:"finished_at,omitempty"`
}

func toAPIOp(o *store.NetOp) apiOpJSON {
	if o.Log == nil {
		o.Log = []store.NetOpLine{}
	}
	return apiOpJSON{ID: o.ID, DeviceID: o.DeviceID, Device: o.Device, Op: o.Op, Params: o.Params, Status: o.Status, Result: o.Result, Reverted: o.Status == store.OpReverted,
		OnDevice: o.Safety, Log: o.Log, By: o.User, Token: o.Token, CreatedAt: o.CreatedAt, StartedAt: o.StartedAt, FinishedAt: o.EndedAt}
}

func (s *Server) apiOp(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		apiError(w, http.StatusNotFound, "no such action")
		return
	}
	o, err := s.store.NetOpByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "no such action")
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toAPIOp(o))
}

// apiDeviceOps lists the newest actions of a device.
func (s *Server) apiDeviceOps(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if ok {
		_, err := s.store.DeviceByID(r.Context(), id)
		ok = err == nil
	}
	if !ok {
		apiError(w, http.StatusNotFound, "no such device")
		return
	}
	list, err := s.store.NetOps(r.Context(), id, 50)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	out := []apiOpJSON{}
	for _, o := range list {
		out = append(out, toAPIOp(o))
	}
	writeJSON(w, http.StatusOK, out)
}

// ---- the work

// opLog is the log of a running action: written to the database line by
// line, without secrets and limited in size.
type opLog struct {
	s       *Server
	id      int64
	mu      sync.Mutex
	secrets []string
	lines   []store.NetOpLine
}

const (
	opLogLines = 100
	opLogLine  = 400
)

// clean removes secrets and control characters and cuts the text at max
// bytes.
func (l *opLog) clean(t string, max int) string {
	t = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, netops.Mask(t, l.secrets...))
	return strings.ToValidUTF8(clipText(redact(netops.Mask(t, l.secrets...)), max), "")
}

func (l *opLog) hide(secrets ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.secrets = append(l.secrets, secrets...)
}

func (l *opLog) add(ctx context.Context, format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.lines) >= opLogLines {
		l.lines = slices.Delete(l.lines, opLogLines/2, opLogLines/2+1) // the start and the end matter most
	}
	l.lines = append(l.lines, store.NetOpLine{At: l.s.now().UTC(), Text: l.clean(sprintf(format, args...), opLogLine)})
	if err := l.s.store.SetNetOpLog(context.WithoutCancel(ctx), l.id, l.lines); err != nil {
		l.s.log.Error("storing the log of a network action", "op", l.id, "err", err)
	}
}

// opAfterStop is the time to store the end of an action when the server
// stops.
const opAfterStop = 10 * time.Second

// runOp does an action in the background and stores how it ended. pw is
// the password sent with the request (nil: the saved login); it is cleared.
func (s *Server) runOp(op *store.NetOp, user string, pw []byte) {
	defer s.wg.Done()
	defer clear(pw)
	ctx, cancel := context.WithTimeout(s.life, netops.MaxTime)
	defer cancel()
	l := &opLog{s: s, id: op.ID, secrets: []string{string(pw)}}
	o := func() (o netops.Outcome) {
		defer func() {
			if p := recover(); p != nil {
				s.log.Error("network action panicked", "op", op.ID)
				o = netops.Outcome{Status: netops.Failed, Text: "An internal error stopped the action; the state of the device is not known."}
			}
		}()
		return s.doOp(ctx, op, l, user, pw)
	}()
	switch {
	case s.life.Err() != nil && o.Status == netops.Failed:
		end, stop := context.WithTimeout(context.WithoutCancel(ctx), opAfterStop)
		defer stop()
		s.interruptOp(end, op.ID)
		return
	case ctx.Err() != nil && o.Status == netops.Failed:
		o.Text = "The time limit was reached. " + o.Text
	}
	s.finishOp(s.life, op.ID, o.Status, l.clean(o.Text, 1000))
}

// OpStoreRetry is the first pause before the end of an action is stored
// again (tests shorten it); each one is twice as long, up to a minute.
var OpStoreRetry = time.Second

// keepTrying repeats a write until it works: the database may be away for a
// while. It gives up when ctx (the life of the server) ends, after one last
// try; RecoverOps does the rest at the next start.
func keepTrying(ctx context.Context, write func(context.Context) error) error {
	try := func() error {
		c, stop := context.WithTimeout(context.WithoutCancel(ctx), opAfterStop)
		defer stop()
		return write(c)
	}
	for wait := OpStoreRetry; ; wait = min(2*wait, time.Minute) {
		err := try()
		if err == nil || errors.Is(err, store.ErrNotFound) || ctx.Err() != nil {
			return err
		}
		t := time.NewTimer(wait)
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return try()
		}
	}
}

func (s *Server) finishOp(ctx context.Context, id int64, status, text string) {
	var op *store.NetOp
	err := keepTrying(ctx, func(ctx context.Context) (err error) {
		op, err = s.store.FinishNetOp(ctx, id, status, text)
		return err
	})
	if err != nil {
		s.log.Error("storing the end of a network action", "op", id, "err", err)
		return
	}
	left := ""
	if op.Safety != "" && !strings.Contains(text, op.Safety) {
		left = " It may still be on the device: " + op.Safety + "."
	}
	s.log.Info("network action ended", "op", id, "device", op.DeviceID, "action", op.Op, "status", status)
	if err := keepTrying(ctx, func(ctx context.Context) error {
		return s.store.Audit(ctx, op.User+" (API token "+op.Token+")", op.IP, "net.op.result", opTarget(op.DeviceID), sprintf("action #%d on %s: %s: %s. %s%s", op.ID, op.Device, opWhat(op.Op, op.Params), status, text, left))
	}); err != nil {
		s.log.Error("audit log write failed", "action", "net.op.result", "err", err)
	}
}

// interruptOp ends an action whose server stopped.
func (s *Server) interruptOp(ctx context.Context, id int64) {
	op, err := s.store.NetOpByID(ctx, id)
	if err != nil {
		s.log.Error("network action", "op", id, "err", err)
		return
	}
	text := "WatchZit stopped during this action, so the state of the device is not known. Check the device before you try again."
	switch {
	case op.Status == store.OpQueued:
		text = "WatchZit stopped before this action began; nothing was changed on the device."
	case op.Op == netops.Backup:
		text = "WatchZit stopped during the backup; nothing was changed on the device."
	case op.Safety != "":
		text += " This may still be on the device: " + op.Safety + "."
	}
	s.finishOp(ctx, id, store.OpInterrupted, text)
}

// RecoverOps marks the actions a stopped server left behind; the server
// calls it once before it takes requests.
func (s *Server) RecoverOps(ctx context.Context) error {
	list, err := s.store.UnfinishedNetOps(ctx)
	if err != nil {
		return err
	}
	for _, o := range list {
		s.interruptOp(ctx, o.ID)
	}
	return nil
}

func (s *Server) doOp(ctx context.Context, op *store.NetOp, l *opLog, user string, pw []byte) netops.Outcome {
	stop := func(why string) netops.Outcome {
		return netops.Outcome{Status: netops.Failed, Text: "Nothing was changed: " + strings.TrimSuffix(why, ".") + "."}
	}
	if err := s.store.StartNetOp(ctx, op.ID); err != nil {
		return stop("the action could not be started")
	}
	check := func() (*opPlan, string) {
		// the token may have been revoked, or its user disabled, meanwhile
		if ok, err := s.store.OpsTokenValid(ctx, op.TokenID); err != nil {
			s.log.Error("network action", "op", op.ID, "err", err)
			return nil, "internal error"
		} else if !ok {
			return nil, "the API token or its user may not start network actions any more"
		}
		p, err := s.checkOp(ctx, op.DeviceID, op.Op, op.Params, op.OwnLogin)
		var ref *opRefusal
		if errors.As(err, &ref) {
			return nil, ref.msg
		}
		if err != nil {
			s.log.Error("network action", "op", op.ID, "err", err)
			return nil, "internal error"
		}
		return p, ""
	}
	p, why := check()
	if p == nil {
		return stop(why)
	}
	l.hide(p.b.Secret, p.acc.Secret)

	// a fresh backup before every change
	changed, text, err := s.backupForOp(ctx, p.b)
	if err != nil {
		return stop("the configuration backup failed: " + err.Error())
	}
	v, err := s.store.LatestConfig(ctx, p.d.ID)
	if err != nil || v == nil || v.Hash != cfgbackup.Fingerprint(p.b.Method, text) {
		return stop("the configuration backup was not stored")
	}
	if changed {
		l.add(ctx, "configuration backed up (version #%d)", v.ID)
	} else {
		l.add(ctx, "configuration backed up (not changed since version #%d)", v.ID)
	}
	if op.Op == netops.Backup {
		text := "The configuration was backed up; it has not changed since the last version."
		if changed {
			text = "The configuration was backed up as a new version."
		}
		return netops.Outcome{Status: netops.Done, Text: text}
	}
	if op.Op == netops.PortDisable && s.poller != nil {
		// the ports, neighbours and MAC addresses as they are now
		s.poller.Refresh(ctx, p.d.ID)
		s.poller.Topology(ctx, p.d.ID)
		s.poller.RouterTopology(ctx, p.d.ID)
	}
	// everything once more: the backup and the reads took a while
	again := func() (*opPlan, string) {
		q, why := check()
		if q != nil && (!sameHost(q.d.Address, p.d.Address) || q.b.Port != p.b.Port || q.b.HostKey != p.b.HostKey || q.b.Method != p.b.Method) {
			return nil, "the settings of the device were changed meanwhile"
		}
		return q, why
	}
	q, why := again()
	if q == nil {
		return stop(why)
	}
	if !op.OwnLogin {
		user, pw = q.acc.User, []byte(q.acc.Secret)
		defer clear(pw)
		l.hide(q.acc.Secret)
	}
	j := &netops.Job{ID: op.ID, Op: op.Op, Vendor: q.b.Method, Address: q.d.Address, Port: q.b.Port, User: user, Password: pw, HostKey: q.b.HostKey,
		If: op.Params.Port, Version: op.Params.Version, Time: NetOpsTiming,
		Log:    func(f string, a ...any) { l.add(ctx, f, a...) },
		Safety: func(ctx context.Context, t string) error { return s.store.SetNetOpSafety(ctx, op.ID, t) },
		Hide:   []string{q.b.Secret, q.acc.Secret},
		Still: func(context.Context) error {
			if q, why := again(); q == nil {
				return refuse(http.StatusConflict, "", why)
			}
			return nil
		},
		Guard: func(ctx context.Context, seen netops.Seen) error {
			q, why := again()
			if q == nil {
				return refuse(http.StatusConflict, "", why)
			}
			return s.portMayGoOff(ctx, q.d, q.b, op.Params.Port, &seen)
		}}
	o := j.Run(ctx)
	if o.Status != netops.Failed && s.poller != nil {
		// the console shows the new version and port state at once
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer safe.Recover(s.log, "reading a device after a network action")
			c, stop := context.WithTimeout(s.life, 2*time.Minute)
			defer stop()
			s.poller.Refresh(c, op.DeviceID)
		}()
	}
	return o
}

// backupForOp backs up the whole configuration and ends when ctx ends.
func (s *Server) backupForOp(ctx context.Context, b *store.DeviceBackup) (changed bool, text string, err error) {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	type answer struct {
		changed bool
		text    string
		err     error
	}
	ch := make(chan answer, 1)
	go func() {
		defer func() {
			if p := recover(); p != nil {
				safe.Log(s.log, "configuration backup", p)
				ch <- answer{err: fmt.Errorf("internal error during the backup")}
			}
		}()
		c, t, err := s.backupWhole(ctx, b, true)
		ch <- answer{c, t, err}
	}()
	select {
	case a := <-ch:
		return a.changed, a.text, a.err
	case <-ctx.Done():
		return false, "", ctx.Err()
	}
}
