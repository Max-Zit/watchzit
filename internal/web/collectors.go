package web

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/max-zit/watchzit/internal/discovery"
	"github.com/max-zit/watchzit/internal/poller"
	"github.com/max-zit/watchzit/internal/proto"
	"github.com/max-zit/watchzit/internal/safe"
	"github.com/max-zit/watchzit/internal/snmpmon"
	"github.com/max-zit/watchzit/internal/store"
	"github.com/max-zit/watchzit/internal/tsdb"
)

// Remote collectors: an agent marked as collector gets the checks of the
// devices assigned to it (with their passwords and SNMP settings, over its
// pinned TLS channel), runs them with the poller and sends the results.
// It has no web interface of its own; everything is set here.

// collectorState is what a connection was last told to run.
type collectorState struct {
	mu      sync.Mutex
	hash    string
	allowed map[int64]map[int32]bool // check → its series
	since   time.Time                // when it was last told
	// when results last came, and the time of the newest one (see silent)
	heard, newest time.Time
}

// silent tells whether a connected collector owes the result of a check:
// it was due several times and is not among what the collector still sends
// after an outage (oldest results first).
func (c *collectorState) silent(x *store.Check, now time.Time) bool {
	grace := time.Duration(3*x.IntervalS)*time.Second + 2*time.Minute
	c.mu.Lock()
	defer c.mu.Unlock()
	if x.LastRun == nil || now.Sub(*x.LastRun) < grace || now.Sub(c.since) < grace {
		return false
	}
	catchingUp := now.Sub(c.heard) < 2*time.Minute && now.Sub(c.newest) > 2*time.Minute
	return !catchingUp
}

var collectorSync sync.Mutex

// syncCollectors sends each connected agent the checks it runs as a
// collector when they changed (none: it stops collecting).
func (s *Server) syncCollectors() {
	// many changes in a row (a bulk edit, agents reconnecting) make one run
	// plus at most one more
	collectorSyncState.Lock()
	if collectorSyncState.running {
		collectorSyncState.again = true
		collectorSyncState.Unlock()
		return
	}
	collectorSyncState.running = true
	collectorSyncState.Unlock()
	for {
		collectorSync.Lock()
		for _, c := range s.hub.all() {
			s.syncCollector(c)
		}
		collectorSync.Unlock()
		collectorSyncState.Lock()
		if !collectorSyncState.again {
			collectorSyncState.running = false
			collectorSyncState.Unlock()
			return
		}
		collectorSyncState.again = false
		collectorSyncState.Unlock()
	}
}

func (s *Server) syncCollector(c *agentConn) {
	defer safe.Recover(s.log, "updating a remote collector")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := s.sendCollectorConfig(ctx, c, false); err != nil {
		s.log.Warn("cannot update the remote collector", "device", c.deviceID, "err", err)
	}
}

var collectorSyncState struct {
	sync.Mutex
	running, again bool
}

// configHash covers what a collector runs, not the state of the checks
// (status and last values change with every result).
func configHash(cfg poller.RemoteConfig) string {
	type key struct {
		ID, Profile       int64
		Type, Address     string
		Params            store.CheckParams
		Interval          int
		Paused, DevPaused bool
		Secret            string
	}
	ks := make([]key, 0, len(cfg.Checks))
	for _, c := range cfg.Checks {
		ks = append(ks, key{c.Check.ID, c.Check.SNMPProfile, c.Check.Type, c.Check.Address, c.Check.Params, c.Check.IntervalS, c.Check.Paused, c.Check.DevPaused, c.Secret})
	}
	raw, _ := json.Marshal(struct {
		K []key
		S map[int64]poller.RemoteSNMP
	}{ks, cfg.SNMP})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (s *Server) sendCollectorConfig(ctx context.Context, c *agentConn, hello bool) error {
	cfg, allowed, err := s.collectorConfig(ctx, c.deviceID)
	if err != nil {
		return err
	}
	if err := s.keepFromOld(ctx, c, &cfg, allowed); err != nil {
		return err
	}
	hash := configHash(cfg)
	c.coll.mu.Lock()
	defer c.coll.mu.Unlock()
	// after hello always: an agent that was a collector before (and kept
	// running while away) must hear that it is not any more
	if !hello && (hash == c.coll.hash || (c.coll.hash == "" && len(cfg.Checks) == 0)) {
		return nil
	}
	if err := sendAgent(ctx, c.ws, proto.TypeCollectorConfig, cfg); err != nil {
		return err
	}
	c.coll.hash, c.coll.allowed, c.coll.since = hash, allowed, s.now()
	return nil
}

// keepFromOld takes out checks a collector from before 1.16 would run
// otherwise than they are set: it does not ask a database for its
// certificate and reads only the UniFi site "default". They are down, with
// the reason, until the collector is updated.
func (s *Server) keepFromOld(ctx context.Context, c *agentConn, cfg *poller.RemoteConfig, allowed map[int64]map[int32]bool) error {
	c.hmu.Lock()
	v := c.version
	c.hmu.Unlock()
	if v != "" && (!proto.ValidVersion(v) || proto.CompareVersions(v, "1.16.0") >= 0) {
		return nil
	}
	var res []store.CheckResult
	cfg.Checks = slices.DeleteFunc(cfg.Checks, func(x poller.RemoteCheck) bool {
		p := x.Check.Params
		if !(p.TLS && (x.Check.Type == store.CheckPostgres || x.Check.Type == store.CheckMySQL)) && p.Site == "" {
			return false
		}
		delete(allowed, x.Check.ID)
		if !x.Check.Paused && !x.Check.DevPaused {
			res = append(res, store.CheckResult{CheckID: x.Check.ID, At: s.now(), Status: store.StatusDown, Text: "the remote collector must be updated to 1.16 for this check", Values: map[string]float64{}})
		}
		return true
	})
	if len(res) == 0 {
		return nil
	}
	_, err := s.store.SaveResults(ctx, res)
	return err
}

// collectorConfig is what a collector runs: the checks of its devices with
// passwords and SNMP settings opened.
func (s *Server) collectorConfig(ctx context.Context, deviceID int64) (poller.RemoteConfig, map[int64]map[int32]bool, error) {
	cfg := poller.RemoteConfig{Checks: []poller.RemoteCheck{}}
	allowed := map[int64]map[int32]bool{}
	d, err := s.store.DeviceByID(ctx, deviceID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return cfg, nil, err // it keeps the checks it has
	}
	if err != nil || !d.Collector {
		return cfg, allowed, nil
	}
	cs, err := s.store.CollectorChecks(ctx, deviceID)
	if err != nil {
		return cfg, nil, err
	}
	// and, as a backup, the checks of devices whose own collector is offline
	bs, err := s.store.BackupChecks(ctx, deviceID)
	if err != nil {
		return cfg, nil, err
	}
	for _, c := range bs {
		if s.hub.get(c.Collector) == nil {
			cs = append(cs, c)
		}
	}
	for _, c := range cs {
		if !poller.RemoteType(c.Type) {
			continue
		}
		secret, err := s.store.CheckSecret(c)
		if err != nil {
			secret = ""
		}
		cfg.Checks = append(cfg.Checks, poller.RemoteCheck{Check: c, Secret: secret})
		allowed[c.ID] = map[int32]bool{}
		for _, x := range c.Series {
			allowed[c.ID][x.ID] = true
		}
		if c.SNMPProfile != 0 && store.IsSNMP(c.Type) {
			if _, ok := cfg.SNMP[c.SNMPProfile]; ok {
				continue
			}
			pr, err := s.store.SNMPProfileByID(ctx, c.SNMPProfile)
			if err != nil {
				continue
			}
			sc, err := s.store.SNMPConfig(pr)
			if err != nil {
				continue
			}
			if cfg.SNMP == nil {
				cfg.SNMP = map[int64]poller.RemoteSNMP{}
			}
			cfg.SNMP[c.SNMPProfile] = poller.RemoteSNMP{Config: sc, Port: pr.Port}
		}
	}
	return cfg, allowed, nil
}

// notStored: a batch of results is not in the database. The channel is
// closed then: an acknowledgement of a later batch would cover this one
// too, and the collector sends everything unacknowledged again when it is
// back.
type notStored struct{ error }

// maxStoreFails is how often a collector may bring the same results in vain
// before they are left out: they would keep all later ones from coming.
const maxStoreFails = 10

// storeResults stores a batch, with a second try before it is given back.
func (s *Server) storeResults(ctx context.Context, c *agentConn, rr *poller.RemoteResults) error {
	err := s.collectorResults(ctx, c, rr)
	if err == nil {
		return nil
	}
	if errors.Is(err, errNotReady) {
		_ = s.sendCollectorConfig(ctx, c, true)
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(storeRetry):
	}
	if err = s.collectorResults(ctx, c, rr); err == nil {
		return nil
	}
	// only for what the database refuses about the data itself: while it is
	// full, read-only or away everything waits on the collector
	if len(rr.Results) > 0 && store.RefusedOne(err) && ctx.Err() == nil {
		first := rr.Results[0].Result
		l := c.limits
		l.mu.Lock()
		defer l.mu.Unlock()
		if head := strconv.FormatInt(first.CheckID, 10) + " " + first.At.String(); head != l.failed {
			l.failed, l.fails = head, 0
		}
		if l.fails++; l.fails >= maxStoreFails {
			s.log.Error("results of a remote collector cannot be stored and are left out", "device", c.deviceID, "count", len(rr.Results), "err", err)
			l.failed, l.fails = "", 0
			return nil
		}
	}
	return notStored{err}
}

var storeRetry = 2 * time.Second

// minResultGap is the least time between two results of a check (checks
// run at most every ten seconds).
const minResultGap = time.Second

// collectorResults stores what a collector ran — only for checks it was
// given, with their own series.
func (s *Server) collectorResults(ctx context.Context, c *agentConn, rr *poller.RemoteResults) error {
	c.coll.mu.Lock()
	allowed := c.coll.allowed
	c.coll.mu.Unlock()
	if allowed == nil {
		return errNotReady // no checks sent yet: not acknowledged, the collector sends it again
	}
	var ids []int64
	latest := map[int64]int{} // the last result of each check in the batch
	for i, r := range rr.Results {
		ids = append(ids, r.Result.CheckID)
		latest[r.Result.CheckID] = i
	}
	// older than what is stored already (a backup ran it meanwhile, or a
	// batch came twice): not taken
	last, err := s.store.LastRuns(ctx, ids)
	if err != nil {
		return err
	}
	now := s.now()
	if !rr.Now.IsZero() {
		s.agentClocks.note(c.deviceID, now.Sub(rr.Now), now, true)
	}
	shift, clockKnown := s.agentClocks.of(c.deviceID, now)
	var res []store.CheckResult
	var samples []tsdb.Sample
	changed := false                         // checks the collector must hear of
	moved := map[int64]poller.RemoteResult{} // checks whose interface or storage has another index now
	roots := map[int64]string{}              // spanning tree checks that saw another root bridge
	for i, r := range rr.Results {
		series, ok := allowed[r.Result.CheckID]
		if !ok || (r.Result.Status != store.StatusUp && r.Result.Status != store.StatusDown) {
			continue
		}
		r.Result.At = r.Result.At.Add(shift)
		// results kept while the channel was down are up to a day old; a
		// clock far off that could not be compared is set to the console's
		clamped := false
		if clockKnown && r.Result.At.Before(now.Add(-25*time.Hour)) {
			continue
		}
		if at := r.Result.At; at.After(now.Add(time.Minute)) || at.Before(now.Add(-25*time.Hour)) {
			r.Result.At, clamped = now, true
		}
		// Nor what is newer by less than any check takes to run again. This
		// goes by the times of the results: those of a day may come at once.
		// Of several without a time only the last one says how it is now.
		if clamped && i != latest[r.Result.CheckID] {
			continue
		}
		if t, ok := last[r.Result.CheckID]; ok {
			if d := r.Result.At.Sub(t); d < minResultGap && (!clamped || d > -minResultGap) {
				continue
			}
		}
		last[r.Result.CheckID] = r.Result.At
		if len(r.Result.Text) > 500 {
			r.Result.Text = r.Result.Text[:500]
		}
		if len(r.Result.Values) > 32 {
			continue // no check has that many values
		}
		if r.Result.Path != nil {
			r.Result.Path = store.CleanPath(r.Result.Path)
		}
		if r.IfAt != "" {
			gone, err := s.store.InterfaceTaken(ctx, r.Result.CheckID, r.Name, r.IfAt, r.IfMAC)
			if err != nil {
				s.log.Warn("cannot compare the interfaces", "check", r.Result.CheckID, "err", err)
			}
			if gone { // it read another interface
				r.Result.Status, r.Result.Text, r.Result.Values = store.StatusDown, poller.InterfaceNotFound(r.Name).Error(), map[string]float64{}
				r.Samples, changed = nil, true
				s.renumbered(ctx, r.Result.CheckID, r.IfAt)
			}
		}
		if x := r.Result.Switch; x != nil && x.APsRead {
			if err := s.countAPs(ctx, &r); err != nil {
				return err
			}
		}
		res = append(res, r.Result)
		if r.Root != "" {
			roots[r.Result.CheckID] = r.Root
		}
		if r.Index != 0 {
			moved[r.Result.CheckID] = r
		}
		for _, x := range r.Samples {
			if series[x.Series] {
				x.T = r.Result.At
				samples = append(samples, x)
			}
		}
	}
	if len(res) == 0 {
		return nil
	}
	changes, err := s.store.SaveResults(ctx, res)
	if err != nil {
		return err
	}
	if s.tsdb != nil {
		s.tsdb.Add(samples...)
	}
	c.coll.mu.Lock()
	c.coll.heard, c.coll.newest = now, time.Time{}
	for _, r := range res {
		if r.At.After(c.coll.newest) {
			c.coll.newest = r.At
		}
	}
	c.coll.mu.Unlock()
	for id, r := range moved {
		ok, err := s.store.SetCheckIndex(ctx, id, r.Name, r.Index)
		if err != nil {
			s.log.Warn("cannot save the new index of an interface or storage", "check", id, "err", err)
		}
		if ok {
			changed = true
			s.renumbered(ctx, id, r.Name)
		}
	}
	for id, root := range roots {
		ok, err := s.store.SetCheckRoot(ctx, id, root)
		if err != nil {
			s.log.Warn("cannot save the root bridge of a check", "check", id, "err", err)
		}
		changed = changed || ok
	}
	if changed {
		go s.syncCollectors() // #nosec G118 -- own timeout, outlives this message
	}
	if len(changes) > 0 && s.poller != nil && s.poller.OnChange != nil {
		s.poller.OnChange(changes)
	}
	return nil
}

// countAPs counts the access points of a wireless controller by what the
// console knows of it. The collector remembers those it has seen only while
// it runs, and does not hear when one is forgotten here.
func (s *Server) countAPs(ctx context.Context, r *poller.RemoteResult) error {
	c, err := s.store.CheckByID(ctx, r.Result.CheckID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	known, err := s.store.WirelessAPs(ctx, c.DeviceID)
	if err != nil {
		return err
	}
	up, down, clients := poller.CountAPs(r.Result.Switch.APs, known, int(r.Result.Values["clients"]))
	counts := map[string]float64{"aps_up": float64(up), "aps_down": float64(down), "clients": float64(clients)}
	if r.Result.Values == nil {
		r.Result.Values = map[string]float64{}
	}
	for m, v := range counts {
		r.Result.Values[m] = v
	}
	for _, x := range c.Series {
		v, ok := counts[x.Metric]
		if !ok {
			continue
		}
		for i := range r.Samples {
			if r.Samples[i].Series == x.ID {
				r.Samples[i].V = v
			}
		}
	}
	r.Result.Text = snmpmon.APSummary(up, down, clients)
	return nil
}

// renumbered has the interface table of a check's device read again: the
// interface with this name is at the check's index now.
func (s *Server) renumbered(ctx context.Context, check int64, name string) {
	if c, err := s.store.CheckByID(ctx, check); err == nil && c.Type == store.CheckSNMPIf {
		s.poller.Renumbered(ctx, c.DeviceID, name, c.Params.IfIndex)
	}
}

// collectorOffline: the devices of a collector that lost its channel are
// unknown until it is back (not down: the site may be fine).
func (s *Server) collectorOffline(ctx context.Context, deviceID int64) {
	cs, err := s.store.CollectorChecks(ctx, deviceID)
	if err != nil {
		return
	}
	// the devices it was running for another collector that is offline too
	if bs, err := s.store.BackupChecks(ctx, deviceID); err == nil {
		for _, c := range bs {
			if s.hub.get(c.Collector) == nil {
				cs = append(cs, c)
			}
		}
	}
	var res []store.CheckResult
	for _, c := range cs {
		// a connected backup takes them over
		if c.Collector == deviceID && c.Backup != 0 && s.hub.get(c.Backup) != nil {
			continue
		}
		if poller.RemoteType(c.Type) {
			res = append(res, store.CheckResult{CheckID: c.ID, At: s.now(), Status: store.StatusUnknown, Text: "the remote collector is offline"})
		}
	}
	if _, err := s.store.SaveResults(ctx, res); err != nil {
		s.log.Warn("cannot mark the collector's checks", "device", deviceID, "err", err)
	}
}

// handleDeviceCollector: the device page turns an agent into a collector
// or back ("role"), or chooses where a device's checks run ("collector").
func (s *Server) handleDeviceCollector(w http.ResponseWriter, r *http.Request) {
	d := s.loadDevice(w, r)
	if d == nil {
		return
	}
	ctx := r.Context()
	back := "/devices/" + strconv.FormatInt(d.ID, 10)
	if role := r.FormValue("role"); role != "" {
		on := role == "on"
		if err := s.store.SetCollector(ctx, d.ID, on); err != nil {
			s.redirectErr(w, r, back, storeErr(err))
			return
		}
		s.audit(r, "device.collector", "device:"+strconv.FormatInt(d.ID, 10), "remote collector %v on %s", on, d.Name)
		s.poller.Reload()
		if on {
			s.redirect(w, r, back, "This agent is now a remote collector. Choose it under Monitored from on the devices of its network.")
		} else {
			s.redirect(w, r, back, "This agent is no longer a remote collector; the console checks its devices again.")
		}
		return
	}
	_ = r.ParseForm()
	id, _ := strconv.ParseInt(r.FormValue("collector"), 10, 64)
	if _, err := s.store.SetDeviceCollector(ctx, []int64{d.ID}, id); err != nil {
		s.redirectErr(w, r, back, storeErr(err))
		return
	}
	if r.Form.Has("backup") {
		b, _ := strconv.ParseInt(r.FormValue("backup"), 10, 64)
		if _, err := s.store.SetDeviceBackup(ctx, []int64{d.ID}, b); err != nil {
			s.redirectErr(w, r, back, storeErr(err))
			return
		}
	}
	s.audit(r, "device.collector", "device:"+strconv.FormatInt(d.ID, 10), "checks of %s run by collector %d (0 = console)", d.Name, id)
	s.poller.Reload()
	s.redirect(w, r, back, "Saved.")
}

// ---- jobs: discovery scans and SNMP reads done by a collector

var collectorJobs = struct {
	sync.Mutex
	wait map[string]chan poller.RemoteJobResult
	from map[string]int64 // job → the collector that must answer it
}{wait: map[string]chan poller.RemoteJobResult{}, from: map[string]int64{}}

// snmpProfile opens one SNMP profile for a collector.
func (s *Server) snmpProfile(ctx context.Context, id int64) map[int64]poller.RemoteSNMP {
	pr, err := s.store.SNMPProfileByID(ctx, id)
	if err != nil {
		return map[int64]poller.RemoteSNMP{}
	}
	return s.openProfiles([]*store.SNMPProfile{pr})
}

// openProfiles opens SNMP profiles for a collector.
func (s *Server) openProfiles(prs []*store.SNMPProfile) map[int64]poller.RemoteSNMP {
	out := map[int64]poller.RemoteSNMP{}
	for _, pr := range prs {
		if sc, err := s.store.SNMPConfig(pr); err == nil {
			out[pr.ID] = poller.RemoteSNMP{Config: sc, Port: pr.Port}
		}
	}
	return out
}

// collectorJob gives a job to a connected collector and waits for its answer.
func (s *Server) collectorJob(ctx context.Context, collectorID int64, j poller.RemoteJob, timeout time.Duration) (poller.RemoteJobResult, error) {
	if d, err := s.store.DeviceByID(ctx, collectorID); err != nil || !d.Collector {
		return poller.RemoteJobResult{}, errors.New("that device is not a remote collector")
	}
	c := s.hub.get(collectorID)
	if c == nil {
		return poller.RemoteJobResult{}, errors.New("the remote collector is offline")
	}
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return poller.RemoteJobResult{}, err
	}
	j.ID = hex.EncodeToString(b[:])
	ch := make(chan poller.RemoteJobResult, 1)
	collectorJobs.Lock()
	collectorJobs.wait[j.ID], collectorJobs.from[j.ID] = ch, collectorID
	collectorJobs.Unlock()
	defer func() {
		collectorJobs.Lock()
		delete(collectorJobs.wait, j.ID)
		delete(collectorJobs.from, j.ID)
		collectorJobs.Unlock()
	}()
	if err := sendAgent(ctx, c.ws, proto.TypeCollectorJob, j); err != nil {
		return poller.RemoteJobResult{}, err
	}
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case r := <-ch:
		if r.Error != "" {
			return r, errors.New(r.Error)
		}
		return r, nil
	case <-t.C:
		return poller.RemoteJobResult{}, errors.New("the remote collector did not answer in time")
	case <-ctx.Done():
		return poller.RemoteJobResult{}, ctx.Err()
	}
}

// collectorJobDone takes a collector's answer (only to a job it was given).
func (s *Server) collectorJobDone(c *agentConn, r poller.RemoteJobResult) {
	collectorJobs.Lock()
	ch, ok := collectorJobs.wait[r.ID]
	if ok && collectorJobs.from[r.ID] != c.deviceID {
		ok = false
	}
	collectorJobs.Unlock()
	if !ok {
		return
	}
	if len(r.Hosts) > discovery.MaxHosts {
		r.Hosts = r.Hosts[:discovery.MaxHosts]
	}
	select {
	case ch <- r:
	default:
	}
}

// remoteRefresh reads a device through its collector (poller.RemoteRefresh).
func (s *Server) remoteRefresh(ctx context.Context, d *store.Device) error {
	if d.SNMPProfile == 0 {
		return nil
	}
	r, err := s.collectorJob(ctx, s.collectorOf(d), poller.RemoteJob{Kind: poller.JobRead, Address: d.Address, Profile: d.SNMPProfile, SNMP: s.snmpProfile(ctx, d.SNMPProfile)}, 3*time.Minute)
	if err != nil {
		return err
	}
	if r.Read == nil {
		return errors.New("the remote collector read nothing")
	}
	return s.poller.SaveDeviceRead(ctx, d, r.Read)
}

// collectorOf is the collector that runs a device now: its own, or its
// backup while the own one is offline.
func (s *Server) collectorOf(d *store.Device) int64 {
	if d.CollectorID != 0 && s.hub.get(d.CollectorID) == nil && d.BackupID != 0 && s.hub.get(d.BackupID) != nil {
		return d.BackupID
	}
	return d.CollectorID
}

var errNotReady = errors.New("results before the collector got its checks")

// RunCollectorSweep marks the checks of devices whose collector (and its
// backup) is not connected as unknown once they are overdue — also when a
// collector never came back after a console restart, or was assigned while
// it was offline. So it does with those of a connected collector that sends
// no results.
func (s *Server) RunCollectorSweep(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.SweepCollectors(ctx)
		}
	}
}

// SweepCollectors is one pass of RunCollectorSweep.
func (s *Server) SweepCollectors(ctx context.Context) {
	cs, err := s.store.RemoteChecks(ctx)
	if err != nil {
		s.log.Warn("collector sweep", "err", err)
		return
	}
	now := s.now()
	var res []store.CheckResult
	for _, c := range cs {
		if !poller.RemoteType(c.Type) || c.Paused || c.DevPaused || c.Status == store.StatusUnknown {
			continue
		}
		conn := s.hub.get(c.Collector)
		if conn == nil && c.Backup != 0 {
			conn = s.hub.get(c.Backup)
		}
		if conn != nil {
			if conn.coll.silent(c, now) {
				res = append(res, store.CheckResult{CheckID: c.ID, At: now, Status: store.StatusUnknown, Text: "the remote collector sends no results"})
			}
			continue
		}
		grace := time.Duration(2*c.IntervalS)*time.Second + time.Minute
		if c.LastRun != nil && now.Sub(*c.LastRun) < grace {
			continue
		}
		res = append(res, store.CheckResult{CheckID: c.ID, At: now, Status: store.StatusUnknown, Text: "the remote collector is offline"})
	}
	if len(res) == 0 {
		return
	}
	if _, err := s.store.SaveResults(ctx, res); err != nil {
		s.log.Warn("collector sweep", "err", err)
	}
}
