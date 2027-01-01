package web

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/max-zit/watchzit/internal/hypervisor"
	"github.com/max-zit/watchzit/internal/poller"
	"github.com/max-zit/watchzit/internal/proto"
	"github.com/max-zit/watchzit/internal/snmpmon"
	"github.com/max-zit/watchzit/internal/store"
	"github.com/max-zit/watchzit/internal/textcut"
	"github.com/max-zit/watchzit/internal/tsdb"
)

// AgentInterval is how often agents report (seconds).
const AgentInterval = 60

// hub keeps the open agent channels, and what each agent may still send
// (which a new channel must not give it anew).
type hub struct {
	mu     sync.Mutex
	conns  map[int64]*agentConn
	limits map[int64]*agentLimits
}

type agentConn struct {
	deviceID int64
	key      []byte // it signed in with (see closeRemoved)
	limits   *agentLimits
	ws       *websocket.Conn
	cancel   context.CancelFunc
	ifsHash  string // the interfaces last stored for the map
	vlanHash string // the VLANs last stored
	vxHash   string // the VXLANs last stored
	guHash   string // the machines or containers last stored
	// what the agent said in its hello (set by the read loop, read by the
	// "update agent" handlers)
	hmu               sync.Mutex
	version, os, arch string
	coll              collectorState // what it runs as a remote collector
}

func newHub() *hub { return &hub{conns: map[int64]*agentConn{}, limits: map[int64]*agentLimits{}} }

func (h *hub) add(c *agentConn) {
	h.mu.Lock()
	old := h.conns[c.deviceID]
	h.conns[c.deviceID] = c
	if c.limits = h.limits[c.deviceID]; c.limits == nil {
		c.limits = &agentLimits{}
		h.limits[c.deviceID] = c.limits
	}
	h.mu.Unlock()
	if old != nil {
		old.cancel()
		_ = old.ws.Close(websocket.StatusPolicyViolation, "replaced by a newer connection")
	}
}

func (h *hub) remove(c *agentConn) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.conns[c.deviceID] == c {
		delete(h.conns, c.deviceID)
		return true
	}
	return false
}

func (h *hub) get(id int64) *agentConn {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.conns[id]
}

// disconnectAgent closes the channel of a device (agent removed).
func (s *Server) disconnectAgent(id int64) {
	if c := s.hub.get(id); c != nil {
		c.cancel()
		_ = c.ws.Close(websocket.StatusPolicyViolation, "agent removed")
	}
}

// closeRemoved closes the channels whose key is not the one of their device
// any more: the agent was removed (or another one enrolled) at the moment
// it connected.
func (s *Server) closeRemoved(ctx context.Context) {
	conns := s.hub.all() // before the keys are read: a new channel has a new key
	if len(conns) == 0 {
		return
	}
	keys, err := s.store.AgentKeys(ctx)
	if err != nil {
		s.log.Warn("agent sweep", "err", err)
		return
	}
	for _, c := range conns {
		if !bytes.Equal(keys[c.deviceID], c.key) {
			s.log.Warn("closed the channel of a removed agent", "device", c.deviceID)
			c.cancel()
			_ = c.ws.Close(websocket.StatusPolicyViolation, "agent removed")
		}
	}
}

// AgentHandler serves the agent endpoint (its own listener and port).
func (s *Server) AgentHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+proto.PathEnroll, s.handleAgentEnroll)
	mux.HandleFunc("GET "+proto.PathConnect, s.handleAgentConnect)
	mux.HandleFunc("GET /agent/download/{name}", s.handleAgentDownload)
	mux.HandleFunc("GET /agent/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","product":"watchzit"}`))
	})
	h := limitBodies(proto.MaxEnrollBody, nil, mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		s.aclCheck(s.AgentACL, h).ServeHTTP(w, r)
	})
}

func agentError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(proto.Error{Error: msg})
}

// peerKey is the ed25519 key of the agent's TLS client certificate; the
// handshake proved that the agent holds the private key.
func peerKey(r *http.Request) ed25519.PublicKey {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return nil
	}
	k, _ := r.TLS.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	return k
}

func (s *Server) handleAgentEnroll(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	// Counted for a minute and only here: many computers of an office may
	// hold an old code, and its people still have to sign in to the console
	// from the same address. The codes are far too long to be guessed.
	if s.enrollFails.wait(clientKey(ip), s.now()) > 0 {
		agentError(w, http.StatusTooManyRequests, "too many failed enrollments from this address")
		return
	}
	pub := peerKey(r)
	if pub == nil {
		agentError(w, http.StatusUnauthorized, "an ed25519 client certificate is required")
		return
	}
	// the listener has no limit for a whole request (the channels are long)
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(30 * time.Second))
	var req proto.EnrollRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, proto.MaxEnrollBody)).Decode(&req); err != nil {
		agentError(w, http.StatusBadRequest, "bad request")
		return
	}
	if req.Protocol != proto.Version {
		agentError(w, http.StatusBadRequest, "unsupported protocol version")
		return
	}
	a, err := s.store.EnrollAgent(r.Context(), req.Token, pub, req.Hostname, req.OS, req.AgentVersion, req.Addresses, ip)
	switch {
	case errors.Is(err, store.ErrTokenInvalid):
		s.enrollFails.add(clientKey(ip), s.now())
		s.log.Warn("agent enrollment refused", "ip", ip, "hostname", req.Hostname)
		agentError(w, http.StatusForbidden, "the enrollment code is invalid, expired or used up")
		return
	case errors.Is(err, store.ErrConflict):
		agentError(w, http.StatusConflict, "this agent key is already enrolled")
		return
	case err != nil:
		s.log.Error("enrollment failed", "err", err)
		agentError(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.auditAs(r, "agent", "agent.enroll", "device:"+strconv.FormatInt(a.DeviceID, 10), "%q enrolled as device %q (agent %s, %s)", req.Hostname, a.Device, req.AgentVersion, req.OS)
	s.log.Info("agent enrolled", "device", a.DeviceID, "name", a.Device, "ip", ip)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(proto.EnrollResponse{AgentID: a.AgentID, DeviceID: a.DeviceID, Device: a.Device})
}

func (s *Server) handleAgentConnect(w http.ResponseWriter, r *http.Request) {
	pub := peerKey(r)
	if pub == nil {
		agentError(w, http.StatusUnauthorized, "an ed25519 client certificate is required")
		return
	}
	a, err := s.store.AgentByKey(r.Context(), pub)
	if errors.Is(err, store.ErrNotFound) {
		agentError(w, http.StatusUnauthorized, "unknown agent; enroll it again")
		return
	}
	if err != nil {
		agentError(w, http.StatusInternalServerError, "internal error")
		return
	}
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{CompressionMode: websocket.CompressionContextTakeover})
	if err != nil {
		return
	}
	ws.SetReadLimit(proto.MaxMessageSize)
	ctx, cancel := context.WithCancel(context.Background())
	c := &agentConn{deviceID: a.DeviceID, key: pub, ws: ws, cancel: cancel}
	s.hub.add(c)
	ip := clientIP(r)
	again := false // closed so that it connects again and sends its results once more
	defer func() {
		cancel()
		if s.hub.remove(c) {
			if !again { // else the sweeps mark it, if it stays away
				s.agentOffline(a.DeviceID)
			}
			c.coll.mu.Lock()
			wasCollector := c.coll.hash != ""
			c.coll.mu.Unlock()
			if wasCollector && !again {
				octx, ocancel := context.WithTimeout(context.Background(), 30*time.Second)
				s.collectorOffline(octx, a.DeviceID)
				ocancel()
			}
			go s.syncCollectors() // a backup may take over its devices
		}
		_ = ws.CloseNow()
	}()
	// removed between the check above and now: whoever removed it closed the
	// channels there were then, not this one
	if b, err := s.store.AgentByKey(r.Context(), pub); err != nil || b.DeviceID != a.DeviceID {
		_ = ws.Close(websocket.StatusPolicyViolation, "agent removed")
		return
	}
	s.log.Info("agent connected", "device", a.DeviceID, "name", a.Device, "ip", ip)
	for {
		rctx, rcancel := context.WithTimeout(ctx, 3*AgentInterval*time.Second)
		typ, data, err := ws.Read(rctx)
		rcancel()
		if err != nil {
			s.log.Info("agent disconnected", "device", a.DeviceID, "name", a.Device, "reason", err.Error())
			return
		}
		if typ != websocket.MessageText {
			continue
		}
		var env proto.Envelope
		if err := json.Unmarshal(data, &env); err != nil {
			_ = ws.Close(websocket.StatusUnsupportedData, "bad message")
			return
		}
		// more than any agent sends: read slower. Nothing is thrown away, a
		// collector may bring the results of a whole day.
		if w := c.limits.wait(time.Now(), len(data)); w > 0 {
			select {
			case <-ctx.Done():
			case <-time.After(w):
			}
		}
		if err := s.agentMessage(ctx, c, env, ip); err != nil {
			s.log.Warn("agent message failed", "device", a.DeviceID, "type", env.Type, "err", err)
			if errors.As(err, new(notStored)) {
				again = true
				_ = ws.Close(websocket.StatusTryAgainLater, "the results were not stored")
				return
			}
			if env.Type == proto.TypeHello {
				// without it the agent gets no welcome: no watched
				// services, no work as a collector, until it connects again
				again = true
				_ = ws.Close(websocket.StatusTryAgainLater, "the server is not ready")
				return
			}
		}
	}
}

func sendAgent(ctx context.Context, ws *websocket.Conn, typ string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	b, _ := json.Marshal(proto.Envelope{Type: typ, Data: raw})
	wctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return ws.Write(wctx, websocket.MessageText, b)
}

// welcome tells an agent its interval and the services to watch.
func (s *Server) welcome(ctx context.Context, c *agentConn) error {
	cs, err := s.store.DeviceChecks(ctx, c.deviceID)
	if err != nil {
		return err
	}
	w := proto.Welcome{DeviceID: c.deviceID, IntervalSeconds: AgentInterval, Acks: true}
	for _, x := range cs {
		if x.Type == store.CheckAgentService && !x.Paused {
			w.Services = append(w.Services, x.Params.Descr)
		}
		if x.Type == store.CheckAgentProcess && !x.Paused {
			w.Processes = append(w.Processes, x.Params.Descr)
		}
	}
	return sendAgent(ctx, c.ws, proto.TypeWelcome, w)
}

// rewelcome sends a new welcome to a connected agent (watched services changed).
func (s *Server) rewelcome(deviceID int64) {
	if c := s.hub.get(deviceID); c != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := s.welcome(ctx, c); err != nil {
			s.log.Warn("cannot update the agent", "device", deviceID, "err", err)
		}
	}
}

func (s *Server) agentMessage(ctx context.Context, c *agentConn, env proto.Envelope, ip string) error {
	switch env.Type {
	case proto.TypeHello:
		var h proto.Hello
		if err := json.Unmarshal(env.Data, &h); err != nil {
			return err
		}
		if err := s.store.AgentSeen(ctx, c.deviceID, h.AgentVersion, h.OS, ip, true); err != nil {
			return err
		}
		c.hmu.Lock()
		c.version, c.os, c.arch = h.AgentVersion, h.OS, h.Arch
		c.hmu.Unlock()
		if !s.agentOutdated(h.AgentVersion) {
			clearAgentUpdateFailure(c.deviceID)
		}
		if err := s.welcome(ctx, c); err != nil {
			return err
		}
		s.offerAgentUpdate(ctx, c, false)
		if err := s.sendCollectorConfig(ctx, c, true); err != nil {
			s.log.Warn("cannot send the remote collector its checks", "device", c.deviceID, "err", err)
		}
		go s.syncCollectors() // #nosec G118 -- a backup hands its devices back; own timeout, outlives this message
		return nil
	case proto.TypeReport:
		if !c.limits.report(time.Now()) {
			return nil // faster than any agent reports: dropped
		}
		var r proto.Report
		if err := json.Unmarshal(env.Data, &r); err != nil {
			return err
		}
		if err := s.store.AgentSeen(ctx, c.deviceID, "", "", ip, true); err != nil {
			return err
		}
		if err := s.agentEvents(ctx, c, &r, ip); err != nil {
			return err
		}
		return s.agentReport(ctx, c, &r)
	case proto.TypeCollectorJobDone:
		var jr poller.RemoteJobResult
		if err := json.Unmarshal(env.Data, &jr); err != nil {
			return err
		}
		s.collectorJobDone(c, jr)
		return nil
	case proto.TypeCollectorResults:
		var rr poller.RemoteResults
		if err := json.Unmarshal(env.Data, &rr); err != nil {
			return err
		}
		if err := s.storeResults(ctx, c, &rr); err != nil {
			return err
		}
		if rr.Seq != 0 {
			return sendAgent(ctx, c.ws, proto.TypeCollectorAck, poller.RemoteAck{Seq: rr.Seq})
		}
		return nil
	case proto.TypeUpdateResult:
		var ur proto.AgentUpdateResult
		if err := json.Unmarshal(env.Data, &ur); err != nil {
			return err
		}
		s.agentUpdateFailed(ctx, c, ur)
		return nil
	case proto.TypeInventory:
		if !c.limits.inventory(time.Now()) {
			return nil
		}
		var inv proto.Inventory
		if err := json.Unmarshal(env.Data, &inv); err != nil {
			return err
		}
		return s.store.SetAgentInventory(ctx, c.deviceID, &inv)
	}
	return fmt.Errorf("unknown message type %q", env.Type)
}

// agentOffline marks the agent check down when the channel closes.
func (s *Server) agentOffline(deviceID int64) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_ = s.store.AgentSeen(ctx, deviceID, "", "", "", false)
	s.markAgentDown(ctx, deviceID, false)
}

// agentUnpaused: devices or a check are monitored again, which cleared the
// last results. An agent that is away says nothing more, so its check is
// marked down here instead of staying unknown until the agent is back.
func (s *Server) agentUnpaused(ctx context.Context, deviceIDs ...int64) {
	for _, id := range deviceIDs {
		if s.hub.get(id) == nil {
			s.markAgentDown(ctx, id, true)
		}
	}
}

// agentSweepGrace is how long after the start of the server agents may take
// to connect again: they try at least every minute and a half.
const agentSweepGrace = 5 * time.Minute

// RunAgentSweep marks agents that are not connected as offline (see
// SweepAgents).
func (s *Server) RunAgentSweep(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.SweepAgents(ctx)
		}
	}
}

// SweepAgents is one pass of RunAgentSweep. An agent that goes away is
// marked when its channel closes; one that went away while the server was
// off never had a channel in this run, so its check would stay up. Nothing
// is marked in the first minutes, while the agents come back.
func (s *Server) SweepAgents(ctx context.Context) {
	s.closeRemoved(ctx)
	now := s.now()
	if s.agentSweepFrom.IsZero() {
		s.agentSweepFrom = now
	}
	if now.Sub(s.agentSweepFrom) < agentSweepGrace {
		return
	}
	cs, err := s.store.AgentChecks(ctx)
	if err != nil {
		s.log.Warn("agent sweep", "err", err)
		return
	}
	for _, c := range cs {
		last := c.StatusSince
		if c.LastRun != nil {
			last = *c.LastRun
		}
		if c.Status == store.StatusDown || now.Sub(last) <= 3*AgentInterval*time.Second || s.hub.get(c.DeviceID) != nil {
			continue
		}
		_ = s.store.AgentAway(ctx, c.DeviceID)
		s.markAgentDown(ctx, c.DeviceID, false)
	}
}

// markAgentDown marks the agent check of a device (if it has one) down;
// unknown: only one without a result.
func (s *Server) markAgentDown(ctx context.Context, deviceID int64, unknown bool) {
	cs, err := s.store.DeviceChecks(ctx, deviceID)
	if err != nil {
		return
	}
	var res []store.CheckResult
	for _, c := range cs {
		if c.Type == store.CheckAgent && (!unknown || c.Status == store.StatusUnknown) {
			res = append(res, store.CheckResult{CheckID: c.ID, At: s.now(), Status: store.StatusDown, Text: "agent offline", Values: map[string]float64{}})
		}
	}
	if _, err := s.store.SaveResults(ctx, res); err != nil {
		s.log.Warn("cannot mark the agent offline", "device", deviceID, "err", err)
	}
}

func round2(v float64) float64 { return math.Round(v*100) / 100 }

func pct(used, total uint64) float64 {
	if total == 0 {
		return 0
	}
	return round2(float64(used) / float64(total) * 100)
}

// An agent reports every minute; a burst of reportBurst is let through (a
// reconnect), then one per reportGap, so a broken or hostile agent cannot
// flood the database. An inventory comes after a start, once a day and when
// the console asks for it.
const (
	reportBurst    = 5
	reportGap      = 10 * time.Second
	inventoryBurst = 5
	inventoryGap   = time.Minute
	// all messages together: a collector brings a day of results (up to 400
	// messages, some 60 MB) without a pause
	messageBurst = 600
	messageGap   = 100 * time.Millisecond
	byteBurst    = 96 << 20
	bytesPerS    = 1 << 20
)

// agentLimits are what an agent may still send, across its channels.
type agentLimits struct {
	mu                            sync.Mutex
	reports, inventories, msgs, b bucket
	// the results that could not be stored (see storeResults)
	failed string
	fails  int
}

// bucket holds up to burst tokens and gets perS new ones a second.
type bucket struct {
	tokens float64
	at     time.Time
}

func (b *bucket) fill(now time.Time, burst, perS float64) {
	if b.at.IsZero() {
		b.tokens = burst
	} else {
		b.tokens = min(burst, b.tokens+now.Sub(b.at).Seconds()*perS)
	}
	b.at = now
}

func (b *bucket) take(now time.Time, burst int, gap time.Duration) bool {
	b.fill(now, float64(burst), 1/gap.Seconds())
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (l *agentLimits) report(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.reports.take(now, reportBurst, reportGap)
}

func (l *agentLimits) inventory(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.inventories.take(now, inventoryBurst, inventoryGap)
}

// wait counts a message of n bytes and tells how long to wait before it is
// looked at.
func (l *agentLimits) wait(now time.Time, n int) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.msgs.fill(now, messageBurst, 1/messageGap.Seconds())
	l.b.fill(now, byteBurst, bytesPerS)
	l.msgs.tokens--
	l.b.tokens -= float64(n)
	s := max(-l.msgs.tokens*messageGap.Seconds(), -l.b.tokens/bytesPerS, 0)
	return min(time.Duration(s*float64(time.Second)), 30*time.Second)
}

// matchNets finds the check of each reported interface: by its name, for
// the system numbers interfaces anew after a restart or a new card; else by
// its index (it was renamed), unless the report has the check's own
// interface elsewhere.
func matchNets(cs []*store.Check, nets []proto.Net) []*store.Check {
	// of several checks with a name (left from an older renumbering) the one
	// that ran last goes on
	cs = slices.DeleteFunc(slices.Clone(cs), func(c *store.Check) bool { return c.Type != store.CheckAgentNet })
	slices.SortStableFunc(cs, func(a, b *store.Check) int {
		switch {
		case a.LastRun != nil && b.LastRun != nil:
			return b.LastRun.Compare(*a.LastRun)
		case a.LastRun != nil:
			return -1
		case b.LastRun != nil:
			return 1
		}
		return 0
	})
	out := make([]*store.Check, len(nets))
	used, names := map[int64]bool{}, map[string]bool{}
	for _, n := range nets {
		names[store.CleanIfName(n.Name)] = true
	}
	match := func(fits func(p *store.CheckParams, name string, index int) bool) {
		for i, n := range nets {
			for _, c := range cs {
				if out[i] == nil && !used[c.ID] && fits(&c.Params, store.CleanIfName(n.Name), n.Index) {
					out[i], used[c.ID] = c, true
				}
			}
		}
	}
	match(func(p *store.CheckParams, name string, index int) bool {
		return p.IfIndex == index && store.CleanIfName(p.IfName) == name
	})
	match(func(p *store.CheckParams, name string, _ int) bool {
		return name != "" && store.CleanIfName(p.IfName) == name
	})
	match(func(p *store.CheckParams, _ string, index int) bool {
		return p.IfIndex == index && !names[store.CleanIfName(p.IfName)]
	})
	return out
}

// maxAgentChecks: the disks and interfaces made from reports, per device
// and kind (a machine with more is rare; a hostile agent could send
// endless new names).
const maxAgentChecks = 128

// agentChecks are the checks the agent's report fills; missing ones are
// made automatically (interfaces only when they have a link or traffic).
func (s *Server) agentReport(ctx context.Context, c *agentConn, r *proto.Report) error {
	cs, err := s.store.DeviceChecks(ctx, c.deviceID)
	if err != nil {
		return err
	}
	byKey := map[string]*store.Check{}
	key := func(typ string, p store.CheckParams) string {
		switch typ {
		case store.CheckAgentDisk, store.CheckAgentService, store.CheckAgentProcess:
			return typ + "|" + p.Descr
		case store.CheckAgentNet:
			return typ + "|" + strconv.Itoa(p.IfIndex) + "|" + p.IfName
		}
		return typ
	}
	nets := r.Nets[:min(len(r.Nets), 64)]
	netChecks := matchNets(cs, nets)
	for _, x := range cs {
		if store.IsAgent(x.Type) {
			byKey[key(x.Type, x.Params)] = x
		}
	}
	made := map[string]int{}
	for _, x := range cs {
		made[x.Type]++
	}
	created := false
	ensure := func(typ string, p store.CheckParams, name string) *store.Check {
		if x := byKey[key(typ, p)]; x != nil {
			return x
		}
		if (typ == store.CheckAgentDisk || typ == store.CheckAgentNet) && made[typ] >= maxAgentChecks {
			return nil
		}
		id, err := s.store.CreateCheck(ctx, c.deviceID, store.CheckInput{Type: typ, Name: name, Params: p, IntervalS: AgentInterval})
		if err != nil {
			s.log.Warn("cannot add an agent check", "device", c.deviceID, "type", typ, "err", err)
			return nil
		}
		x, err := s.store.CheckByID(ctx, id)
		if err != nil {
			return nil
		}
		byKey[key(typ, p)] = x
		created = true
		made[typ]++
		return x
	}
	at := s.now()
	var res []store.CheckResult
	var samples []tsdb.Sample
	put := func(x *store.Check, status, text string, vals map[string]float64) {
		if x == nil || x.Paused {
			return
		}
		res = append(res, store.CheckResult{CheckID: x.ID, At: at, Status: status, Text: text, Values: vals})
		for _, se := range x.Series {
			if v, ok := vals[se.Metric]; ok {
				samples = append(samples, tsdb.Sample{Series: se.ID, T: at, V: v})
			}
		}
	}
	up := time.Duration(r.Uptime) * time.Second
	agentText := fmt.Sprintf("online, up %dd %02dh", int(up.Hours())/24, int(up.Hours())%24)
	agentVals := map[string]float64{"uptime_s": math.Round(r.Uptime)}
	if !r.Time.IsZero() {
		// the report is sent as soon as it is taken: its time is the machine's clock
		off := r.Time.Sub(at)
		s.agentClocks.note(c.deviceID, -off, at, false)
		agentVals["clock_offset_s"] = math.Round(math.Abs(off.Seconds())*10) / 10
		if off.Abs() >= time.Second {
			agentText += ", clock " + snmpmon.OffsetText(off)
		}
	}
	put(ensure(store.CheckAgent, store.CheckParams{}, "Agent"), store.StatusUp, agentText, agentVals)
	cpu := map[string]float64{"cpu_pct": round2(r.CPU)}
	cpuText := fmt.Sprintf("%.0f%%", r.CPU)
	if r.Load1 != nil {
		cpu["load1"] = round2(*r.Load1)
		cpuText += fmt.Sprintf(", load %.2f", *r.Load1)
	}
	put(ensure(store.CheckAgentCPU, store.CheckParams{}, "CPU"), store.StatusUp, cpuText, cpu)
	mem := map[string]float64{"mem_pct": pct(r.MemUsed, r.MemTotal), "mem_used_b": float64(r.MemUsed)}
	memText := fmt.Sprintf("%.0f%% of %s", pct(r.MemUsed, r.MemTotal), bytesText(r.MemTotal))
	if r.SwapTotal > 0 {
		mem["swap_pct"] = pct(r.SwapUsed, r.SwapTotal)
		memText += fmt.Sprintf(", swap %.0f%%", mem["swap_pct"])
	}
	put(ensure(store.CheckAgentMem, store.CheckParams{}, "Memory"), store.StatusUp, memText, mem)
	for i, d := range r.Disks {
		if i < 64 && d.NoAnswer {
			put(byKey[key(store.CheckAgentDisk, store.CheckParams{Descr: d.Mount})], store.StatusDown, "the network drive does not answer", nil)
			continue
		}
		if i >= 64 || d.Total < 64<<20 {
			continue // tiny boot partitions say little
		}
		p := store.CheckParams{Descr: d.Mount}
		put(ensure(store.CheckAgentDisk, p, d.Mount), store.StatusUp, fmt.Sprintf("%.0f%% of %s", pct(d.Used, d.Total), bytesText(d.Total)),
			map[string]float64{"used_pct": pct(d.Used, d.Total), "used_b": float64(d.Used)})
	}
	var ifs []store.Interface
	var vlans []store.VLANPort
	for i, n := range nets {
		ifs = append(ifs, store.Interface{Index: n.Index, Name: n.Name, Descr: n.Alias, MAC: n.MAC, Speed: n.Speed, AdminUp: true, OperUp: n.Up})
		for j, id := range n.VLANs {
			if j < 64 {
				vlans = append(vlans, store.VLANPort{VLAN: id, IfIndex: n.Index, Tagged: true})
			}
		}
		x := netChecks[i]
		if x != nil && x.Params.IfIndex != n.Index && store.CleanIfName(n.Name) == store.CleanIfName(x.Params.IfName) {
			if _, err := s.store.SetCheckIndex(ctx, x.ID, x.Params.IfName, n.Index); err != nil {
				s.log.Warn("cannot save the new index of an interface", "check", x.ID, "err", err)
			}
		}
		if x == nil && (n.Up || (n.InBps != nil && *n.InBps > 0)) && n.MAC != "" {
			x = ensure(store.CheckAgentNet, store.CheckParams{IfIndex: n.Index, IfName: n.Name}, n.Name)
		}
		vals := map[string]float64{}
		text := "link down"
		status := store.StatusDown
		if n.Up {
			status, text = store.StatusUp, "up"
			if n.Speed > 0 {
				text += ", " + speedText(n.Speed)
			}
		}
		if n.InBps != nil && n.OutBps != nil {
			vals["in_bps"], vals["out_bps"] = round2(*n.InBps), round2(*n.OutBps)
			text += " · ↓ " + bitsText(*n.InBps) + "  ↑ " + bitsText(*n.OutBps)
		}
		if n.InErr != nil && n.OutErr != nil {
			vals["in_err"], vals["out_err"] = round2(*n.InErr), round2(*n.OutErr)
		}
		if len(vals) == 0 {
			vals = nil // first report after a start: keep the last values
		}
		put(x, status, text, vals)
	}
	for _, sv := range r.Services {
		x := byKey[key(store.CheckAgentService, store.CheckParams{Descr: sv.Name})]
		status, v := store.StatusDown, 0.0
		if sv.Running {
			status, v = store.StatusUp, 1
		}
		put(x, status, sv.State, map[string]float64{"running": v})
	}
	for _, pr := range r.Processes {
		x := byKey[key(store.CheckAgentProcess, store.CheckParams{Descr: pr.Name})]
		status, text := store.StatusDown, "not running"
		if pr.Count > 0 {
			status, text = store.StatusUp, fmt.Sprintf("%d running · CPU %s%% · %s", pr.Count, strconv.FormatFloat(pr.CPU, 'f', -1, 64), bytesText(pr.Mem))
		}
		put(x, status, text, map[string]float64{"count": float64(pr.Count), "cpu_pct": round2(pr.CPU), "mem_b": float64(pr.Mem)})
	}
	if _, err := s.store.SaveResults(ctx, res); err != nil {
		return err
	}
	s.tsdb.Add(samples...)
	// the map links ports through the interfaces
	sort.Slice(ifs, func(i, j int) bool { return ifs[i].Index < ifs[j].Index })
	h, _ := json.Marshal(ifs)
	if string(h) != c.ifsHash {
		if err := s.store.SetInterfaces(ctx, c.deviceID, ifs); err != nil {
			return err
		}
		c.ifsHash = string(h)
	}
	if v, _ := json.Marshal(vlans); string(v) != c.vlanHash {
		if err := s.store.SetDeviceVLANs(ctx, c.deviceID, store.VLANFromAgent, vlans); err != nil {
			return err
		}
		c.vlanHash = string(v)
	}
	vx := make([]store.VXLAN, 0, len(r.VXLANs))
	for _, x := range r.VXLANs {
		vx = append(vx, store.VXLAN{VNI: x.VNI, Name: x.Name, Local: x.Local, Remotes: x.Remotes, Port: x.Port})
	}
	if v, _ := json.Marshal(vx); string(v) != c.vxHash {
		if err := s.store.SetDeviceVXLANs(ctx, c.deviceID, store.VLANFromAgent, vx); err != nil {
			return err
		}
		c.vxHash = string(v)
	}
	if err := s.storeGuests(ctx, c, r); err != nil {
		return err
	}
	if created {
		s.log.Info("agent checks added", "device", c.deviceID)
	}
	return nil
}

func bytesText(b uint64) string {
	u := []string{"B", "KiB", "MiB", "GiB", "TiB", "PiB"}
	v := float64(b)
	i := 0
	for v >= 1024 && i < len(u)-1 {
		v /= 1024
		i++
	}
	return fmt.Sprintf("%.1f %s", v, u[i])
}

func speedText(bps int64) string {
	switch {
	case bps >= 1e9 && bps%1e9 == 0:
		return fmt.Sprintf("%d Gbit/s", bps/1e9)
	case bps >= 1e6:
		return fmt.Sprintf("%d Mbit/s", bps/1e6)
	}
	return fmt.Sprintf("%d kbit/s", bps/1e3)
}

func bitsText(bps float64) string {
	u := []string{"bit/s", "kbit/s", "Mbit/s", "Gbit/s", "Tbit/s"}
	i := 0
	for bps >= 1000 && i < len(u)-1 {
		bps /= 1000
		i++
	}
	return fmt.Sprintf("%.3g %s", bps, u[i])
}

// storeGuests keeps the Hyper-V machines or Docker containers an agent
// reports as the device's hypervisor inventory, when they changed.
func (s *Server) storeGuests(ctx context.Context, c *agentConn, r *proto.Report) error {
	if r.Guests == nil {
		return nil
	}
	h, _ := json.Marshal(r.Guests)
	if string(h) == c.guHash {
		return nil
	}
	d, err := s.store.DeviceByID(ctx, c.deviceID)
	if err != nil {
		return err
	}
	inv := &hypervisor.Inventory{Kind: r.Guests.Kind, Product: r.Guests.Product, VMs: []hypervisor.VM{},
		Hosts: []hypervisor.Host{{Name: d.Name, Address: d.Address, Up: true, CPUPct: round2(r.CPU), MemB: int64(min(r.MemTotal, 1<<62)), MemUsedB: int64(min(r.MemUsed, 1<<62))}}} // #nosec G115 -- capped
	for _, g := range r.Guests.Items {
		v := hypervisor.VM{ID: g.ID, Name: cutName(g.Name), Host: d.Name, State: g.State, OS: cutName(g.OS), CPUs: g.CPUs, MemB: g.MemB,
			CPUPct: round2(g.CPUPct), MemPct: round2(g.MemPct), IPs: g.IPs}
		if r.Guests.Kind == hypervisor.Docker {
			v.Kind = "ct"
		}
		if len(inv.VMs) < 2000 {
			inv.VMs = append(inv.VMs, v)
		}
	}
	if err := s.store.SetHVInventory(ctx, c.deviceID, s.now(), inv); err != nil {
		return err
	}
	c.guHash = string(h)
	return nil
}

func cutName(s string) string { return textcut.Cut(s, 200) }

// maxAgentEvents limits the messages of one report.
const maxAgentEvents = 100

// agentEvents keeps the error messages an agent read from the Windows
// event logs or the systemd journal with the syslog messages: the Logs
// page shows them and log triggers match them.
func (s *Server) agentEvents(ctx context.Context, c *agentConn, r *proto.Report, ip string) error {
	if len(r.Events) == 0 {
		return nil
	}
	src, _ := netip.ParseAddr(ip)
	if !src.IsValid() {
		src = netip.IPv4Unspecified()
	}
	host := ""
	if d, err := s.store.DeviceByID(ctx, c.deviceID); err == nil {
		host = d.Name
	}
	now := s.now()
	var ms []store.LogMessage
	for i, e := range r.Events {
		if i >= maxAgentEvents {
			break
		}
		at := e.Time
		if at.IsZero() || at.After(now.Add(time.Hour)) || at.Before(now.AddDate(0, 0, -7)) {
			at = now
		}
		lvl := min(max(e.Level, 0), 7)
		tag := e.Source
		if e.Log != "" {
			tag = e.Log + "/" + e.Source
		}
		msg := e.Message
		if e.ID != 0 {
			msg = "[" + strconv.Itoa(e.ID) + "] " + msg
		}
		ms = append(ms, store.LogMessage{At: at, DeviceID: c.deviceID, Source: src, Kind: store.LogAgent, Facility: -1, Severity: lvl, Host: host, Tag: tag, Message: msg})
	}
	return s.store.AddLogs(ctx, ms)
}
