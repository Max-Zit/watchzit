// Package logrecv receives syslog messages (RFC 3164 and RFC 5424 over UDP)
// and SNMP v1/v2c traps and informs from devices, finds the device by the
// sender's address and stores the messages in batches.
package logrecv

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/max-zit/watchzit/internal/safe"
	"github.com/max-zit/watchzit/internal/snmp"
	"github.com/max-zit/watchzit/internal/store"
)

// Config is what Settings → Syslog and traps sets.
type Config struct {
	Syslog      bool     `json:"syslog"`
	SyslogPort  int      `json:"syslog_port"`
	Traps       bool     `json:"traps"`
	TrapPort    int      `json:"trap_port"`
	KeepDays    int      `json:"keep_days"`
	Communities []string `json:"communities,omitempty"` // accepted trap communities (empty: any)
	Unknown     bool     `json:"unknown"`               // also keep messages of addresses no device has
	// SyslogHost and TrapHost: the address to listen on (from the server's
	// command line; empty: all addresses).
	SyslogHost string `json:"-"`
	TrapHost   string `json:"-"`
}

// Defaults: off, standard ports, 30 days.
func Defaults() Config {
	return Config{SyslogPort: 514, TrapPort: 162, KeepDays: 30, Unknown: true}
}

// Store is what the receiver needs of the database.
type Store interface {
	AddLogs(ctx context.Context, ms []store.LogMessage) error
	DeviceAddresses(ctx context.Context) (map[netip.Addr]int64, error)
	SenderAddresses(ctx context.Context) (map[netip.Addr]int64, error) // also of devices added by name
	PruneLogs(ctx context.Context, before time.Time) (int64, error)
}

// Receiver runs the listeners.
type Receiver struct {
	st  Store
	log *slog.Logger
	now func() time.Time

	mu      sync.Mutex
	cfg     Config
	conns   []net.PacketConn
	addrs   map[netip.Addr]int64
	knowing bool // addrs were read at least once, with the devices added by name
	queue   []store.LogMessage
	waiting int // in the queue or on the way to the database
	strange int // of them from addresses no device has
	dropped int
	// messages of addresses no device has, in this minute, and how many were
	// too many since the start
	minute        time.Time
	minuteStrange int
	tooMany       int64
	lastErr       string
	// Received counts the messages since the start (status page).
	Received int64
}

// New makes a receiver; Run starts it.
func New(st Store, log *slog.Logger) *Receiver {
	return &Receiver{st: st, log: log, now: time.Now, addrs: map[netip.Addr]int64{}}
}

// Status is the state for the settings page.
func (r *Receiver) Status() (cfg Config, received int64, dropped int, lastErr string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cfg, r.Received, r.dropped, r.lastErr
}

// Apply (re)opens the listeners for cfg.
func (r *Receiver) Apply(cfg Config) error {
	r.mu.Lock()
	for _, c := range r.conns {
		_ = c.Close()
	}
	r.conns, r.cfg, r.lastErr = nil, cfg, ""
	r.mu.Unlock()
	var errs []string
	if cfg.Syslog {
		if c, err := net.ListenPacket("udp", net.JoinHostPort(cfg.SyslogHost, strconv.Itoa(cfg.SyslogPort))); err != nil {
			errs = append(errs, "syslog port "+strconv.Itoa(cfg.SyslogPort)+": "+err.Error())
		} else {
			r.add(c)
			go r.serve(c, false)
		}
	}
	if cfg.Traps {
		if c, err := net.ListenPacket("udp", net.JoinHostPort(cfg.TrapHost, strconv.Itoa(cfg.TrapPort))); err != nil {
			errs = append(errs, "trap port "+strconv.Itoa(cfg.TrapPort)+": "+err.Error())
		} else {
			r.add(c)
			go r.serve(c, true)
		}
	}
	if len(errs) > 0 {
		r.mu.Lock()
		r.lastErr = strings.Join(errs, "; ")
		r.mu.Unlock()
		return &applyError{r.lastErr}
	}
	return nil
}

type applyError struct{ s string }

func (e *applyError) Error() string { return e.s }

func (r *Receiver) add(c net.PacketConn) {
	r.mu.Lock()
	r.conns = append(r.conns, c)
	r.mu.Unlock()
}

// Addr is the local address of the first listener (tests).
func (r *Receiver) Addr(trap bool) net.Addr {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.conns {
		p := c.LocalAddr().(*net.UDPAddr).Port
		if (trap && p == r.cfgPort(true)) || (!trap && p == r.cfgPort(false)) {
			return c.LocalAddr()
		}
	}
	if len(r.conns) > 0 {
		return r.conns[0].LocalAddr()
	}
	return nil
}

func (r *Receiver) cfgPort(trap bool) int {
	if trap {
		return r.cfg.TrapPort
	}
	return r.cfg.SyslogPort
}

// maxQueue bounds the messages waiting to be stored (a flood is dropped).
const maxQueue = 20000

// Anybody can send from an address no device has (also a forged one). Such
// messages get at most half a queue and MaxUnknown a minute, so a flood of
// them neither keeps out the devices' messages nor fills the disk.
const (
	maxStrange = maxQueue / 2
	MaxUnknown = 6000
)

// DroppedUnknown is how many messages of addresses no device has were left
// out since the start, because too many came at once.
func (r *Receiver) DroppedUnknown() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.tooMany
}

func (r *Receiver) serve(c net.PacketConn, trap bool) {
	buf := make([]byte, 65535)
	for {
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			return // closed by Apply or Close
		}
		ua, ok := from.(*net.UDPAddr)
		if !ok {
			continue
		}
		src, _ := netip.AddrFromSlice(ua.IP)
		r.take(c, trap, src.Unmap(), from, buf[:n])
	}
}

// take reads one datagram.
func (r *Receiver) take(c net.PacketConn, trap bool, src netip.Addr, from net.Addr, b []byte) {
	defer safe.Recover(r.log, "reading a syslog message or trap") // it can hold anything
	m := store.LogMessage{At: r.now(), Source: src}
	if trap {
		t, err := snmp.ParseTrap(b)
		if err != nil || !r.community(t.Community) {
			return
		}
		// UDP sources can be spoofed: answer informs only from known
		// devices, so the port cannot reflect traffic at others (an
		// inform from an unknown address is still kept when allowed)
		if a := t.InformAnswer(); a != nil && r.known(src) {
			_, _ = c.WriteTo(a, from)
		}
		m.Kind, m.Facility, m.Severity, m.Message = store.LogTrap, -1, 4, t.Text()
		m.Tag = "snmp-trap"
		if t.Version == 1 && t.Agent.IsValid() && !t.Agent.IsUnspecified() {
			m.Host = t.Agent.String()
		}
	} else {
		m.Kind = store.LogSyslog
		m.Facility, m.Severity, m.Host, m.Tag, m.Message = ParseSyslog(b)
		if m.Message == "" {
			return
		}
	}
	r.enqueue(m)
}

func (r *Receiver) community(c string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.cfg.Communities) == 0 {
		return true
	}
	for _, x := range r.cfg.Communities {
		if x == c {
			return true
		}
	}
	return false
}

// known tells whether an address belongs to a device.
func (r *Receiver) known(a netip.Addr) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.addrs[a] != 0
}

func (r *Receiver) enqueue(m store.LogMessage) {
	m.Trim() // what waits is no longer than what is stored
	r.mu.Lock()
	defer r.mu.Unlock()
	m.DeviceID = r.addrs[m.Source]
	if m.DeviceID == 0 && !r.cfg.Unknown {
		return
	}
	// (until the devices are known, every sender may be one)
	if strange := m.DeviceID == 0 && r.knowing; strange {
		if at := m.At.Truncate(time.Minute); !at.Equal(r.minute) {
			r.minute, r.minuteStrange = at, 0
		}
		if r.minuteStrange >= MaxUnknown || r.strange >= maxStrange {
			if r.tooMany++; r.tooMany == 1 {
				r.log.Warn("syslog: too many messages from addresses no device has, some are dropped", "source", m.Source)
			}
			return
		}
		r.minuteStrange++
		r.strange++
	} else if r.waiting-r.strange >= maxQueue {
		r.dropped++
		return
	}
	r.waiting++
	r.queue = append(r.queue, m)
	r.Received++
}

// Flush stores the waiting messages. Those the database did not take stay
// for the next time and count as waiting (see enqueue).
func (r *Receiver) Flush(ctx context.Context) error {
	r.mu.Lock()
	q := r.queue
	r.queue = nil
	r.mu.Unlock()
	for len(q) > 0 {
		n := min(len(q), 1000)
		err := r.st.AddLogs(ctx, q[:n])
		if store.RefusedOne(err) {
			// a message the database never takes must not hold up the others
			err = r.oneByOne(ctx, q[:n])
		}
		if err != nil {
			r.mu.Lock()
			r.queue = append(q[:len(q):len(q)], r.queue...)
			r.mu.Unlock()
			return err
		}
		r.gone(q[:n])
		q = q[n:]
	}
	return nil
}

// gone takes messages off the count of those that wait.
func (r *Receiver) gone(ms []store.LogMessage) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.waiting -= len(ms)
	for i := range ms {
		if ms[i].DeviceID == 0 && r.strange > 0 {
			r.strange--
		}
	}
}

// oneByOne stores a batch message by message, without the ones the database
// refuses. After another error what was stored may come a second time.
func (r *Receiver) oneByOne(ctx context.Context, ms []store.LogMessage) error {
	refused := 0
	for i := range ms {
		err := r.st.AddLogs(ctx, ms[i:i+1])
		if store.RefusedOne(err) {
			refused++
			r.log.Warn("syslog: message refused", "source", ms[i].Source, "err", err)
		} else if err != nil {
			return err
		}
	}
	r.mu.Lock()
	r.dropped += refused
	r.mu.Unlock()
	return nil
}

// refresh reloads the device addresses, with names the ones of devices that
// were added by name too (that can take some seconds).
func (r *Receiver) refresh(ctx context.Context, names bool) {
	read := r.st.DeviceAddresses
	if names {
		read = r.st.SenderAddresses
	}
	a, err := read(ctx)
	if err != nil {
		r.log.Error("syslog: device addresses", "err", err)
		return
	}
	r.mu.Lock()
	r.addrs, r.knowing = a, r.knowing || names
	r.mu.Unlock()
}

// follow keeps the device addresses up to date until ctx ends.
func (r *Receiver) follow(ctx context.Context) {
	defer safe.Recover(r.log, "syslog: device addresses")
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		r.refresh(ctx, true)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Run stores messages every second, reloads device addresses every minute
// and deletes old messages every hour, until ctx ends.
func (r *Receiver) Run(ctx context.Context) {
	r.refresh(ctx, false)
	go r.follow(ctx) // looking names up must not hold up the messages
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var n int
	for {
		select {
		case <-ctx.Done():
			r.Close()
			last, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := r.Flush(last); err != nil {
				r.log.Error("syslog: the last messages were not stored", "err", err)
			}
			return
		case <-tick.C:
			if err := r.Flush(ctx); err != nil {
				r.log.Error("syslog: storing messages", "err", err)
			}
			n++
			if n%3600 == 1 {
				r.mu.Lock()
				days := r.cfg.KeepDays
				r.mu.Unlock()
				if days > 0 {
					if _, err := r.st.PruneLogs(ctx, r.now().AddDate(0, 0, -days)); err != nil {
						r.log.Error("syslog: deleting old messages", "err", err)
					}
				}
			}
		}
	}
}

// Close stops the listeners.
func (r *Receiver) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.conns {
		_ = c.Close()
	}
	r.conns = nil
}

// Refresh reloads the device addresses now (tests, after adding devices).
func (r *Receiver) Refresh(ctx context.Context) { r.refresh(ctx, true) }

// SetClock replaces the clock (tests).
func (r *Receiver) SetClock(now func() time.Time) { r.now = now }

var months = map[string]bool{"Jan": true, "Feb": true, "Mar": true, "Apr": true, "May": true, "Jun": true, "Jul": true, "Aug": true, "Sep": true, "Oct": true, "Nov": true, "Dec": true}

// ParseSyslog reads a syslog message: RFC 5424 ("<PRI>1 TIMESTAMP HOST APP
// PROCID MSGID SD MSG"), RFC 3164 ("<PRI>Mmm dd hh:mm:ss HOST TAG: MSG") or
// what many devices send in between (no time, no host). Without a priority
// it is user.notice.
func ParseSyslog(b []byte) (facility, severity int, host, tag, msg string) {
	s := strings.TrimRight(strings.ToValidUTF8(string(b), "?"), "\r\n\x00 ")
	facility, severity = 1, 5
	if strings.HasPrefix(s, "<") {
		if i := strings.IndexByte(s, '>'); i > 1 && i <= 4 {
			if p, err := strconv.Atoi(s[1:i]); err == nil && p >= 0 && p <= 191 {
				facility, severity = p/8, p%8
				s = s[i+1:]
			}
		}
	}
	// RFC 5424
	if strings.HasPrefix(s, "1 ") {
		f := strings.SplitN(s[2:], " ", 6)
		if len(f) == 6 {
			host, tag = nil5424(f[1]), nil5424(f[2])
			rest := f[5]
			if strings.HasPrefix(rest, "[") { // structured data
				depth := 0
				for i, c := range rest {
					if c == '[' {
						depth++
					} else if c == ']' {
						depth--
						if depth == 0 && (i+1 == len(rest) || rest[i+1] == ' ') {
							rest = strings.TrimPrefix(rest[i+1:], " ")
							break
						}
					}
				}
			} else {
				rest = strings.TrimPrefix(rest, "- ")
			}
			return facility, severity, host, tag, strings.TrimPrefix(rest, string(rune(0xfeff)))
		}
	}
	// RFC 3164 time stamp
	if len(s) >= 16 && months[s[:3]] && s[3] == ' ' && s[6] == ' ' && s[9] == ':' {
		s = strings.TrimLeft(s[15:], " ")
		// a host name before the tag (no ":" in it)
		if sp := strings.IndexByte(s, ' '); sp > 0 && !strings.ContainsAny(s[:sp], ":[") {
			if next := s[sp+1:]; strings.Contains(strings.SplitN(next, " ", 2)[0], ":") || strings.Contains(strings.SplitN(next, " ", 2)[0], "[") {
				host, s = s[:sp], next
			}
		}
	}
	// TAG[pid]: message
	if i := strings.Index(s, ": "); i > 0 && i < 64 && !strings.ContainsAny(s[:i], " ") {
		tag, s = s[:i], s[i+2:]
		if j := strings.IndexByte(tag, '['); j > 0 {
			tag = tag[:j]
		}
	}
	return facility, severity, host, tag, strings.TrimSpace(s)
}

func nil5424(s string) string {
	if s == "-" {
		return ""
	}
	return s
}
