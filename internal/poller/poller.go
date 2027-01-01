// Package poller runs the checks of all devices on their intervals, stores
// their results and feeds the metric store.
package poller

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"math/rand/v2"
	"net/netip"
	"reflect"
	"sync"
	"time"

	"github.com/max-zit/watchzit/internal/checks"
	"github.com/max-zit/watchzit/internal/hypervisor"
	"github.com/max-zit/watchzit/internal/probe"
	"github.com/max-zit/watchzit/internal/safe"
	"github.com/max-zit/watchzit/internal/snmp"
	"github.com/max-zit/watchzit/internal/snmpmon"
	"github.com/max-zit/watchzit/internal/store"
	"github.com/max-zit/watchzit/internal/tsdb"
)

// Poller schedules and runs checks.
type Poller struct {
	store *store.Store
	db    *tsdb.DB
	log   *slog.Logger
	now   func() time.Time

	// Workers is the number of checks run at the same time.
	Workers int
	// OnChange is told about checks that went up or down.
	OnChange func([]store.StatusChange)
	// OnReload is told when the checks changed (remote collectors get theirs).
	OnReload func()
	// RemoteRefresh reads a device that a remote collector runs (SNMP facts
	// and interfaces) and stores it.
	RemoteRefresh func(ctx context.Context, d *store.Device) error

	mu         sync.Mutex
	entries    map[int64]*entry
	reload     chan struct{}
	profiles   map[int64]*store.SNMPProfile
	counters   map[int64]*counterState // last raw counters per check
	vlanSync   map[int64]time.Time     // last read of a router's VLANs per device
	lastPath   map[int64][]string      // the hop addresses of the last trace per check
	hvSync     map[int64]time.Time     // last full read of a hypervisor per device
	haLast     map[int64][2]string     // HA role and its source last stored per device
	switchLast map[int64]*switchMem    // port security and access points of the last run per check
	ifSearch   map[int64]ifSearched    // last search in vain for a renumbered interface per check
	renumbered map[int64]time.Time     // devices with new interface numbers: when to read their table again

	// a remote collector (no store): what the console sent, where results go
	results func([]RemoteResult)
	snmpCfg map[int64]RemoteSNMP
	secrets map[int64]string
}

type counterState struct {
	at     time.Time
	vals   map[string]snmpmon.Counter
	uptime uint64            // the device's sysUpTime with them (0: not read)
	params store.CheckParams // what the check read then
	addr   string            // and from which device address
}

// follows tells whether a reading of c continues these counters.
// A check whose settings changed (another interface or OID) or whose device has
// another address reads another
// counter, so it starts anew. The timeout and the root bridge last seen do
// not matter for that.
func (s *counterState) follows(c *store.Check) bool {
	p := c.Params
	old := s.params
	old.TimeoutMS, old.Root = p.TimeoutMS, p.Root
	return s.addr == c.Address && reflect.DeepEqual(old, p)
}

type entry struct {
	c       *store.Check
	next    time.Time
	running bool
	index   int    // a collector: where the interface or storage is now, until the console sends it
	root    string // a collector: the spanning tree root it saw, until the console sends it
}

// New creates a poller.
func New(st *store.Store, db *tsdb.DB, log *slog.Logger) *Poller {
	return &Poller{store: st, db: db, log: log, now: time.Now, Workers: 64, entries: map[int64]*entry{}, reload: make(chan struct{}, 1), profiles: map[int64]*store.SNMPProfile{}, counters: map[int64]*counterState{}, vlanSync: map[int64]time.Time{}, hvSync: map[int64]time.Time{}, lastPath: map[int64][]string{}, haLast: map[int64][2]string{}, ifSearch: map[int64]ifSearched{}, renumbered: map[int64]time.Time{}}
}

// Reload makes the poller read the checks again (after a change).
func (p *Poller) Reload() {
	select {
	case p.reload <- struct{}{}:
	default:
	}
	if p.OnReload != nil {
		p.OnReload()
	}
}

// RunNow runs a check at the next tick.
func (p *Poller) RunNow(id int64) {
	p.mu.Lock()
	if e := p.entries[id]; e != nil {
		e.next = time.Time{}
	}
	p.mu.Unlock()
}

func (p *Poller) load(ctx context.Context) error {
	cs, err := p.store.AllChecks(ctx)
	if err != nil {
		return err
	}
	profs, err := p.store.SNMPProfiles(ctx)
	if err != nil {
		return err
	}
	now := p.now()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.profiles = map[int64]*store.SNMPProfile{}
	for _, pr := range profs {
		p.profiles[pr.ID] = pr
	}
	seen := map[int64]bool{}
	for _, c := range cs {
		if store.IsAgent(c.Type) {
			continue // the agent reports these itself
		}
		if c.Collector != 0 && RemoteType(c.Type) {
			continue // a remote collector runs it
		}
		seen[c.ID] = true
		if e := p.entries[c.ID]; e != nil {
			if e.c.IntervalS != c.IntervalS {
				e.next = now
			}
			e.c = c
			continue
		}
		// Spread new checks over their interval so 500 devices do not all
		// start in the same second; a fresh check runs within 3 seconds.
		delay := time.Duration(rand.Int64N(int64(min(c.IntervalS, 3)) * int64(time.Second))) // #nosec G404 -- jitter
		if time.Since(c.CreatedAt) > time.Minute {
			delay = time.Duration(rand.Int64N(int64(c.IntervalS) * int64(time.Second))) // #nosec G404 -- jitter
		}
		p.entries[c.ID] = &entry{c: c, next: now.Add(delay)}
	}
	for id := range p.entries {
		if !seen[id] {
			delete(p.entries, id)
			delete(p.counters, id)
			delete(p.ifSearch, id)
		}
	}
	return nil
}

// Run polls until ctx ends.
func (p *Poller) Run(ctx context.Context) {
	if p.store == nil {
		p.runRemote(ctx)
		return
	}
	if err := p.load(ctx); err != nil {
		p.log.Error("poller: cannot load checks", "err", err)
	}
	jobs := make(chan *store.Check, p.Workers)
	results := make(chan outcome, p.Workers*4)
	var wg sync.WaitGroup
	for i := 0; i < p.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p.work(ctx, jobs, results)
		}()
	}
	saved := make(chan struct{})
	go func() {
		p.saveLoop(ctx, results)
		close(saved)
	}()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	reload := time.NewTicker(time.Minute)
	defer reload.Stop()
	// facts and interfaces of SNMP devices: soon after start, then hourly
	refresh := time.NewTimer(20 * time.Second)
	defer refresh.Stop()
	// where devices are plugged in, every 15 minutes (first after 2)
	topo := time.NewTicker(15 * time.Minute)
	defer topo.Stop()
	go func() {
		defer safe.Recover(p.log, "reading the topology")
		select {
		case <-ctx.Done():
		case <-time.After(2 * time.Minute):
			p.Topology(ctx)
		}
	}()
	var refreshing sync.WaitGroup
	defer refreshing.Wait()
	for {
		select {
		case <-ctx.Done():
			close(jobs)
			wg.Wait()
			close(results)
			<-saved
			return
		case <-p.reload:
			if err := p.load(ctx); err != nil {
				p.log.Error("poller: cannot load checks", "err", err)
			}
		case <-reload.C:
			if err := p.load(ctx); err != nil {
				p.log.Error("poller: cannot load checks", "err", err)
			}
		case <-tick.C:
			p.dispatch(ctx, jobs)
			for _, id := range p.dueRenumbered() {
				refreshing.Add(1)
				go func() { defer refreshing.Done(); p.Refresh(ctx, id) }()
			}
		case <-topo.C:
			refreshing.Add(1)
			go func() { defer refreshing.Done(); p.Topology(ctx) }()
		case <-refresh.C:
			refresh.Reset(time.Hour)
			refreshing.Add(1)
			go func() { defer refreshing.Done(); p.Refresh(ctx, 0) }()
		}
	}
}

// work runs checks until jobs is closed. When ctx ends (the server or the
// agent stops), the checks that were running failed for that reason alone:
// they say nothing about their devices, so they give no result.
func (p *Poller) work(ctx context.Context, jobs <-chan *store.Check, results chan<- outcome) {
	for c := range jobs {
		if ctx.Err() == nil {
			if o := p.runCheck(ctx, c); ctx.Err() == nil {
				results <- o
				continue
			}
		}
		p.done(c.ID)
	}
}

func (p *Poller) dispatch(ctx context.Context, jobs chan<- *store.Check) {
	now := p.now()
	p.mu.Lock()
	var due []*store.Check
	for _, e := range p.entries {
		if e.running || e.c.Paused || e.c.DevPaused || now.Before(e.next) {
			continue
		}
		e.running = true
		e.next = now.Add(time.Duration(e.c.IntervalS) * time.Second)
		due = append(due, e.c)
	}
	p.mu.Unlock()
	for _, c := range due {
		select {
		case jobs <- c:
		case <-ctx.Done():
			return
		}
	}
}

type outcome struct {
	res     store.CheckResult
	samples []tsdb.Sample
	// a collector: the interface or storage with this name moved to this index
	index int
	name  string
	ifAt  string // or its index has this other name now: is it a renamed one?
	ifMAC string // and its MAC address
	root  string // a collector: the spanning tree root the console does not have yet
}

func (p *Poller) done(id int64) {
	p.mu.Lock()
	if e := p.entries[id]; e != nil {
		e.running = false
	}
	p.mu.Unlock()
}

// saveLoop writes results in batches.
func (p *Poller) saveLoop(ctx context.Context, results <-chan outcome) {
	var batch []store.CheckResult
	flush := func() {
		if len(batch) == 0 {
			return
		}
		defer safe.Recover(p.log, "saving results")
		defer func() { batch = batch[:0] }()
		c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		changes, err := p.store.SaveResults(c, batch)
		cancel()
		if err != nil {
			p.log.Error("poller: cannot save results", "err", err)
		}
		if len(changes) > 0 && p.OnChange != nil {
			p.OnChange(changes)
		}
	}
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case o, ok := <-results:
			if !ok {
				flush()
				return
			}
			batch = append(batch, o.res)
			p.db.Add(o.samples...)
			p.done(o.res.CheckID)
			if len(batch) >= 500 {
				flush()
			}
		case <-t.C:
			flush()
		}
	}
}

// round2 keeps two decimals (0.01 ms is finer than any network measures,
// and decimal values are stored much smaller).
func round2(v float64) float64 {
	if math.Abs(v) > 1e15 { // no decimals left, and v*100 could overflow
		return v
	}
	return math.Round(v*100) / 100
}

func ms(d time.Duration) float64 { return round2(float64(d) / float64(time.Millisecond)) }

func seriesID(c *store.Check, metric string) int32 {
	for _, s := range c.Series {
		if s.Metric == metric {
			return s.ID
		}
	}
	return 0
}

// runCheck runs one check. A device can answer anything: an answer that
// makes the check panic fails this check, not the program.
func (p *Poller) runCheck(ctx context.Context, c *store.Check) (o outcome) {
	defer func() {
		if r := recover(); r != nil {
			safe.Log(p.log, fmt.Sprintf("check %d (%s) of %s", c.ID, c.Type, c.Device), r)
			o = outcome{res: store.CheckResult{CheckID: c.ID, At: p.now(), Status: store.StatusDown, Values: map[string]float64{},
				Text: "internal error while reading the answer (see the log)"}}
		}
	}()
	return p.readCheck(ctx, c)
}

// readCheck does the work of runCheck (never longer than the interval).
func (p *Poller) readCheck(ctx context.Context, c *store.Check) outcome {
	limit := time.Duration(c.IntervalS) * time.Second
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	now := p.now()
	o := outcome{res: store.CheckResult{CheckID: c.ID, At: now, Status: store.StatusDown, Values: map[string]float64{}}}
	sample := func(metric string, v float64) {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return // no measured value; a collector could not send it either
		}
		o.res.Values[metric] = v
		if id := seriesID(c, metric); id != 0 {
			o.samples = append(o.samples, tsdb.Sample{Series: id, T: now, V: v})
		}
	}
	if store.IsService(c.Type) {
		p.runService(ctx, c, &o, sample)
		return o
	}
	addr, err := probe.Resolve(ctx, c.Address)
	if err != nil {
		o.res.Text = err.Error()
		if c.Type == store.CheckICMP {
			sample("loss_pct", 100)
		}
		return o
	}
	timeout := time.Duration(c.Params.TimeoutMS) * time.Millisecond
	switch c.Type {
	case store.CheckICMP:
		r, err := probe.Ping(ctx, addr, c.Params.Count, timeout)
		if err != nil && r.Sent == 0 {
			o.res.Text = err.Error()
			return o
		}
		sample("loss_pct", round2(r.Loss()))
		if avg, ok := r.AvgRTT(); ok {
			sample("rtt_ms", ms(avg))
			o.res.Status = store.StatusUp
			o.res.Text = fmt.Sprintf("%.2f ms, %.0f%% loss", ms(avg), r.Loss())
		} else {
			o.res.Text = "no answer (100% loss)"
		}
	case store.CheckTrace:
		p.runTrace(ctx, c, addr, timeout, &o, sample)
	case store.CheckTCP:
		rtt, err := probe.TCPConnect(ctx, addr, c.Params.Port, timeout)
		if err != nil {
			o.res.Text = err.Error()
			return o
		}
		sample("connect_ms", ms(rtt))
		o.res.Status = store.StatusUp
		o.res.Text = fmt.Sprintf("open, %.2f ms", ms(rtt))
	default:
		if !store.IsSNMP(c.Type) {
			o.res.Text = "unknown check type"
			break
		}
		p.runSNMP(ctx, c, addr, timeout, now, &o, sample)
	}
	if o.res.Status == store.StatusUp && len(o.res.Values) == 0 {
		o.res.Values = nil // keep the last values (first counter poll after a start)
	}
	return o
}

// snmpClient opens a client with the device's profile.
func (p *Poller) snmpClient(profileID int64, addr netip.Addr, timeout time.Duration) (*snmp.Client, error) {
	p.mu.Lock()
	pr := p.profiles[profileID]
	rs, remote := p.snmpCfg[profileID]
	p.mu.Unlock()
	if p.store == nil {
		if !remote || rs.Port < 1 || rs.Port > 65535 {
			return nil, errors.New("the device has no SNMP profile")
		}
		cfg := rs.Config
		cfg.Timeout = timeout
		return snmp.Dial(netip.AddrPortFrom(addr, uint16(rs.Port)), cfg) // #nosec G115 -- port is 1–65535
	}
	if pr == nil {
		return nil, errors.New("the device has no SNMP profile")
	}
	cfg, err := p.store.SNMPConfig(pr)
	if err != nil {
		return nil, err
	}
	cfg.Timeout = timeout
	return snmp.Dial(netip.AddrPortFrom(addr, uint16(pr.Port)), cfg) // #nosec G115 -- port is 1–65535
}

func (p *Poller) runSNMP(ctx context.Context, c *store.Check, addr netip.Addr, timeout time.Duration, now time.Time, o *outcome, sample func(string, float64)) {
	cl, err := p.snmpClient(c.SNMPProfile, addr, timeout)
	if err != nil {
		o.res.Text = err.Error()
		return
	}
	defer cl.Close()
	start := time.Now()
	r, err := snmpmon.Poll(ctx, cl, c)
	if c.Type == store.CheckSNMPIf {
		c, r, err = p.followInterface(ctx, cl, c, r, err, o)
	}
	defer func() { p.tellMoved(c, o) }()
	if err != nil {
		o.res.Text = err.Error()
		return
	}
	if c.Type == store.CheckSNMP {
		sample("response_ms", ms(time.Since(start)))
		if st, err := snmpmon.VRRP(ctx, cl); err == nil {
			p.haState(ctx, c.DeviceID, st, "vrrp")
		}
	}
	if r.Params != nil && c.Type == store.CheckSNMPStor {
		c = p.moveCheck(ctx, c, *r.Params)
	} else if r.Params != nil && c.Type == store.CheckSNMPSTP {
		p.keepRoot(ctx, c, *r.Params)
	} else if r.Params != nil && p.store != nil {
		if err := p.store.UpdateCheckParams(ctx, c.ID, *r.Params); err != nil {
			p.log.Warn("poller: cannot save check parameters", "check", c.ID, "err", err)
		}
	}
	for m, v := range r.Gauges {
		sample(m, round2(v))
	}
	if len(r.Counters) > 0 {
		p.mu.Lock()
		prev := p.counters[c.ID]
		p.counters[c.ID] = &counterState{at: now, vals: r.Counters, uptime: r.Uptime, params: c.Params, addr: c.Address}
		p.mu.Unlock()
		if prev != nil && prev.follows(c) {
			rates := counterRates(prev, now, r)
			for m, v := range rates {
				sample(m, round2(v))
			}
			in, okIn := rates["in_bps"]
			out, okOut := rates["out_bps"]
			if okIn && okOut {
				// the part after " · " is what the port tiles show
				r.Text += " · ↓ " + bitsText(in) + "  ↑ " + bitsText(out)
			}
		}
	}
	o.res.Text = r.Text
	if r.Up {
		o.res.Status = store.StatusUp
	}
	switch c.Type {
	case store.CheckSNMPSTP, store.CheckSNMPPortSec, store.CheckSNMPWLC:
		p.keepSwitching(ctx, c, o, sample, r.STP, r.PortSec, r.PortSecSource, r.APs, 0)
	}
}

// counterRates turns the counters of a reading into rates against the
// previous one. Nothing when the device restarted meanwhile (its sysUpTime
// went back: the counters began again, a 32-bit one would look wrapped).
// When both readings carry sysUpTime, its difference is the time span: it is
// read in the same request as the counters, so free of the poller's own
// timing jitter. A 32-bit counter that went backwards counts as a wrap only
// when the rate that gives fits the interface's speed (with a little room);
// a higher one is a misread wrap (a restart without sysUpTime), not traffic.
// Every other rate is kept as read, also above the nominal speed: a fully
// loaded link or an interface that reports a lower speed than it carries.
func counterRates(prev *counterState, now time.Time, r snmpmon.Reading) map[string]float64 {
	rates := map[string]float64{}
	if r.Uptime > 0 && prev.uptime > 0 && r.Uptime < prev.uptime {
		return rates
	}
	dt := now.Sub(prev.at).Seconds()
	if r.Uptime > 0 && prev.uptime > 0 {
		// hundredths of a second; only when it is a sane match for the wall
		// clock (a device clock that stalls or races is not trusted)
		if up := float64(r.Uptime-prev.uptime) / 100; up >= 1 && up >= dt/2 && up <= dt*2 {
			dt = up
		}
	}
	for m, cur := range r.Counters {
		old, ok := prev.vals[m]
		if !ok {
			continue
		}
		v, ok := rate(old, cur, dt)
		if !ok {
			continue
		}
		if cur.Bits == 32 && cur.V < old.V && cur.Max > 0 && v > cur.Max*1.1 {
			continue
		}
		rates[m] = v
	}
	return rates
}

// rate turns two counter readings into a change per second. A 32-bit
// counter that went backwards wrapped; a 64-bit one and one of errors
// (NoWrap) was reset (reboot).
// A sum over a different set of sources than last time gives no rate, nor
// does a switch between the 32-bit and the 64-bit counter: they are two
// counters with different values.
func rate(prev, cur snmpmon.Counter, dt float64) (float64, bool) {
	if dt < 1 || prev.Set != cur.Set || prev.Bits != cur.Bits {
		return 0, false
	}
	var d uint64
	switch {
	case cur.V >= prev.V:
		d = cur.V - prev.V
	case cur.Bits == 32 && !cur.NoWrap && prev.V <= math.MaxUint32:
		d = cur.V + (1 << 32) - prev.V
	default:
		return 0, false
	}
	return float64(d) / dt * cur.Mul, true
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

// Refresh reads facts and interfaces of SNMP devices (all when id is 0).
func (p *Poller) Refresh(ctx context.Context, id int64) {
	devs, err := p.store.DevicesWithSNMP(ctx)
	if err != nil {
		p.log.Error("poller: cannot list SNMP devices", "err", err)
		return
	}
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for _, d := range devs {
		if (id != 0 && d.ID != id) || d.Paused {
			continue
		}
		if d.CollectorID != 0 {
			// read by its remote collector (when the console can reach it)
			if p.RemoteRefresh != nil {
				wg.Add(1)
				go func() {
					defer wg.Done()
					defer safe.Recover(p.log, "reading "+d.Name+" through its collector")
					if err := p.RemoteRefresh(ctx, d); err != nil {
						p.log.Debug("poller: SNMP refresh through the collector failed", "device", d.Name, "err", err)
					}
				}()
			}
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			defer safe.Recover(p.log, "reading "+d.Name)
			if err := p.refreshDevice(ctx, d); err != nil {
				p.log.Debug("poller: SNMP refresh failed", "device", d.Name, "err", err)
			}
		}()
	}
	wg.Wait()
}

func (p *Poller) refreshDevice(ctx context.Context, d *store.Device) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cl, err := p.dialDevice(ctx, d)
	if err != nil {
		return err
	}
	defer cl.Close()
	rd, err := ReadDevice(ctx, cl)
	if err != nil {
		return err
	}
	return p.SaveDeviceRead(ctx, d, rd)
}

func (p *Poller) dialDevice(ctx context.Context, d *store.Device) (*snmp.Client, error) {
	addr, err := probe.Resolve(ctx, d.Address)
	if err != nil {
		return nil, err
	}
	return p.snmpClient(d.SNMPProfile, addr, 3*time.Second)
}

// DeviceRead is what an SNMP refresh reads from a device (a remote
// collector reads it and sends it to the console).
type DeviceRead struct {
	Facts      store.Facts       `json:"facts"`
	Interfaces []store.Interface `json:"interfaces"`
	VLANs      []store.VLANPort  `json:"vlans,omitempty"`
	VLANsRead  bool              `json:"vlans_read"`
}

// ReadDevice reads the facts, interfaces and VLANs of a device.
func ReadDevice(ctx context.Context, cl *snmp.Client) (*DeviceRead, error) {
	f, err := snmpmon.Facts(ctx, cl)
	if err != nil {
		return nil, err
	}
	ifs, err := snmpmon.Interfaces(ctx, cl)
	if err != nil {
		return nil, err
	}
	rd := &DeviceRead{Interfaces: ifs}
	if vs, err := snmpmon.VLANs(ctx, cl); err == nil {
		rd.VLANs, rd.VLANsRead = vs, true
	}
	_ = snmpmon.Inventory(ctx, cl, &f) // last; not read: SetFacts keeps the stored one
	rd.Facts = f
	return rd, nil
}

// SaveDeviceRead stores what a refresh read.
func (p *Poller) SaveDeviceRead(ctx context.Context, d *store.Device, rd *DeviceRead) error {
	rd.Facts.Updated = p.now()
	if err := p.store.SetFacts(ctx, d.ID, rd.Facts); err != nil {
		return err
	}
	if err := p.store.SetInterfaces(ctx, d.ID, rd.Interfaces); err != nil {
		return err
	}
	if !rd.VLANsRead {
		p.log.Debug("poller: SNMP VLANs not read", "device", d.Name)
		return nil
	}
	return p.store.SetDeviceVLANs(ctx, d.ID, store.VLANFromSNMP, rd.VLANs)
}

// runService runs a check of a service (web page, certificate, DNS,
// database, RouterOS, JSON API, a machine over SSH or WinRM).
func (p *Poller) runService(ctx context.Context, c *store.Check, o *outcome, sample func(string, float64)) {
	t := checks.Target{Host: c.Address}
	if c.Type != store.CheckHTTP && c.Type != store.CheckJSON && c.Type != store.CheckRouterOS && c.Type != store.CheckHypervisor && c.Type != store.CheckPortSec && c.Type != store.CheckWireless {
		addr, err := probe.Resolve(ctx, c.Address)
		if err != nil {
			o.res.Text = err.Error()
			return
		}
		t.Addr = addr
	}
	secret, err := p.checkSecret(c)
	if err != nil {
		o.res.Text = "the saved password cannot be read; enter it again"
		return
	}
	t.Secret = secret
	t.TrustNewKey = p.store != nil
	if c.Type == store.CheckHypervisor && p.store == nil {
		o.res.Text = "hypervisors are read by the console"
		return
	}
	if c.Type == store.CheckHypervisor {
		p.runHypervisor(ctx, c, secret, o, sample)
		return
	}
	if c.Type == store.CheckPortSec || c.Type == store.CheckWireless {
		p.runSwitchAPI(ctx, c, t, o, sample)
		return
	}
	r := checks.Run(ctx, c.Type, c.Params, t, time.Duration(c.Params.TimeoutMS)*time.Millisecond)
	if r.HostKey != "" && p.store != nil && c.Params.HostKey == "" {
		if saved, err := p.store.SetCheckHostKey(ctx, c, r.HostKey); err != nil {
			p.log.Warn("poller: host key not saved", "check", c.ID, "err", err)
		} else if saved {
			p.log.Info("poller: SSH host key accepted on first use", "check", c.ID, "device", c.Device, "key", r.HostKey)
			p.Reload() // the next run checks the saved key
		}
	}
	for k, v := range r.Values {
		sample(k, round2(v))
	}
	o.res.Text = r.Text
	if r.Up {
		o.res.Status = store.StatusUp
		if c.Type == store.CheckRouterOS {
			p.routerVLANs(ctx, c, t)
			if st, err := checks.RouterOSVRRP(ctx, c.Params, t); err == nil {
				p.haState(ctx, c.DeviceID, st, "routeros")
			}
		}
	}
}

// routerVLANs reads the bridge VLANs and the VXLANs of a RouterOS device,
// at most every ten minutes, and keeps the VLANs with the ports matched by
// interface name.
func (p *Poller) routerVLANs(ctx context.Context, c *store.Check, t checks.Target) {
	if p.store == nil {
		return // a collector: the console reads VLANs itself
	}
	p.mu.Lock()
	due := p.now().Sub(p.vlanSync[c.DeviceID]) >= 10*time.Minute
	if due {
		p.vlanSync[c.DeviceID] = p.now()
	}
	p.mu.Unlock()
	if !due {
		return
	}
	vs, err := checks.RouterOSVLANs(ctx, c.Params, t)
	if err != nil {
		p.log.Debug("poller: RouterOS VLANs not read", "device", c.DeviceID, "err", err)
		return
	}
	ifs, err := p.store.Interfaces(ctx, c.DeviceID)
	if err != nil {
		return
	}
	idx := ifIndexes(ifs)
	p.routerTopology(ctx, c, t, idx)
	out := make([]store.VLANPort, 0, len(vs))
	for _, v := range vs {
		out = append(out, store.VLANPort{VLAN: v.ID, Name: v.Name, IfIndex: idx[v.Port], Tagged: v.Tagged})
	}
	if err := p.store.SetDeviceVLANs(ctx, c.DeviceID, store.VLANFromRouterOS, out); err != nil {
		p.log.Warn("poller: cannot save the VLANs", "device", c.DeviceID, "err", err)
	}
	xs, err := checks.RouterOSVXLANs(ctx, c.Params, t)
	if err != nil {
		p.log.Debug("poller: RouterOS VXLANs not read", "device", c.DeviceID, "err", err)
		return
	}
	if err := p.store.SetDeviceVXLANs(ctx, c.DeviceID, store.VLANFromRouterOS, xs); err != nil {
		p.log.Warn("poller: cannot save the VXLANs", "device", c.DeviceID, "err", err)
	}
}

// haState stores the HA role a device reports when it changed. A source
// that finds nothing does not clear what another source found.
func (p *Poller) haState(ctx context.Context, deviceID int64, state, source string) {
	if p.store == nil {
		return // a collector: the console keeps HA roles
	}
	p.mu.Lock()
	last, seen := p.haLast[deviceID]
	if state == "" && (!seen || last[1] != source) {
		p.mu.Unlock()
		return
	}
	if seen && last == [2]string{state, source} {
		p.mu.Unlock()
		return
	}
	p.haLast[deviceID] = [2]string{state, source}
	p.mu.Unlock()
	if err := p.store.SetHAState(ctx, deviceID, state, source); err != nil {
		// not stored: the next run tries again
		p.mu.Lock()
		if p.haLast[deviceID] == [2]string{state, source} {
			if seen {
				p.haLast[deviceID] = last
			} else {
				delete(p.haLast, deviceID)
			}
		}
		p.mu.Unlock()
		p.log.Warn("poller: cannot save the HA role", "device", deviceID, "err", err)
	}
}

// runHypervisor reads the hosts, machines and datastores of VMware vSphere
// or Proxmox VE, stores their values and keeps the inventory for the
// device page and maps. Guest systems and addresses take a request per
// machine, so they are read every ten minutes and kept in between.
func (p *Poller) runHypervisor(ctx context.Context, c *store.Check, secret string, o *outcome, sample func(string, float64)) {
	p.mu.Lock()
	details := p.now().Sub(p.hvSync[c.DeviceID]) >= 10*time.Minute
	if details {
		p.hvSync[c.DeviceID] = p.now()
	}
	p.mu.Unlock()
	timeout := max(time.Duration(c.Params.TimeoutMS)*time.Millisecond, 20*time.Second)
	if details {
		timeout = 2 * time.Minute
	}
	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	inv, err := hypervisor.Read(rctx, hypervisor.Conn{Platform: c.Params.HV, Address: c.Address, Port: c.Params.Port, User: c.Params.User,
		Secret: secret, Insecure: c.Params.Insecure, Details: details})
	if err != nil {
		o.res.Text = err.Error()
		if details {
			p.mu.Lock()
			delete(p.hvSync, c.DeviceID)
			p.mu.Unlock()
		}
		return
	}
	// what was read has to be kept, however long it took
	kctx, kcancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer kcancel()
	if old, err := p.store.HVInventoryOf(kctx, c.DeviceID); err == nil && old != nil {
		inv.Merge(&old.Inventory)
	}
	m := inv.Metrics()
	for k, v := range m {
		sample(k, v)
	}
	if err := p.store.SetHVInventory(kctx, c.DeviceID, p.now(), inv); err != nil {
		p.log.Warn("poller: cannot save the hypervisor inventory", "device", c.DeviceID, "err", err)
	}
	o.res.Status = store.StatusUp
	o.res.Text = fmt.Sprintf("%s: %d hosts, %.0f of %.0f machines running, CPU %.0f%%, memory %.0f%%", inv.Product, len(inv.Hosts), m["vms_running"], m["vms_total"], m["cpu_pct"], m["mem_pct"])
	if ds, ok := m["ds_used_pct"]; ok {
		o.res.Text += fmt.Sprintf(", fullest datastore %.0f%%", ds)
	}
	if m["hosts_down"] > 0 {
		o.res.Text += fmt.Sprintf(", %.0f hosts down", m["hosts_down"])
	}
}

// checkSecret is the opened password of a check (a collector got it from
// the console).
func (p *Poller) checkSecret(c *store.Check) (string, error) {
	if p.store == nil {
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.secrets[c.ID], nil
	}
	return p.store.CheckSecret(c)
}
