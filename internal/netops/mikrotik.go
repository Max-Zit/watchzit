package netops

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// MikroTik RouterOS: every command is one SSH exec on the same connection.
// RouterOS reports errors as text, so a change prints wz-ok when it worked
// and every answer is checked in full.

// mtEntry starts the name of the scheduler entries WatchZit adds.
const mtEntry = "watchzit-op-"

// minFree is the free space a RouterOS update needs (the packages are up
// to about 20 MB).
const minFree = 32 << 20

// mtQuote writes s as a RouterOS string. Only printable ASCII is allowed.
func mtQuote(s string) (string, error) {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c > 0x7e {
			return "", errors.New("a character that is not allowed")
		}
		if c == '"' || c == '\\' || c == '$' || c == '?' {
			b.WriteByte('\\')
		}
		b.WriteByte(c)
	}
	b.WriteByte('"')
	return b.String(), nil
}

type mt struct {
	j     *Job
	c     *ssh.Client
	close func()
}

func (j *Job) mtOpen(ctx context.Context, limit time.Duration) (*mt, error) {
	c, done, err := j.dial(ctx, limit)
	if err != nil {
		return nil, err
	}
	return &mt{j, c, done}, nil
}

// ask runs a command and returns what it printed.
func (m *mt) ask(cmd string) (string, error) {
	s, err := m.c.NewSession()
	if err != nil {
		return "", err
	}
	defer s.Close()
	scr := newScreen(maxAnswer, m.close)
	s.Stdout, s.Stderr = scr, scr
	err = s.Run(cmd)
	if scr.tooMuch() {
		return "", errTooMuch
	}
	var noStatus *ssh.ExitMissingError
	var status *ssh.ExitError
	if err != nil && !errors.As(err, &noStatus) && !errors.As(err, &status) {
		return "", err
	}
	return strings.TrimSpace(strings.ReplaceAll(scr.since(0), "\r", "")), nil
}

// do runs a change; only the answer wz-ok is a success.
func (m *mt) do(cmd string) error {
	out, err := m.ask(`:do {` + cmd + `; :put "wz-ok"} on-error={:put "wz-failed"}`)
	if err != nil {
		return err
	}
	if out != "wz-ok" && !strings.HasSuffix(out, "\nwz-ok") {
		return errors.New("the device answered: " + m.j.short(out))
	}
	return nil
}

// plain runs a command that prints its progress. Unlike do it keeps the text
// of a refusal: RouterOS allows updates only to a login with the policy
// right (the group full, or one of its own), not to the group write.
func (m *mt) plain(cmd string) error {
	out, err := m.ask(cmd)
	if err != nil {
		return err
	}
	if strings.Contains(out, "not enough permissions") {
		return errors.New("the login may not update RouterOS: its group needs the policy right")
	}
	if notAccepted.MatchString(out) {
		return errors.New("the device answered: " + m.j.short(out))
	}
	return nil
}

func (m *mt) number(cmd string) (int64, error) {
	out, err := m.ask(cmd)
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseInt(out, 10, 64)
	if err != nil || n < 0 {
		return 0, errors.New("the device answered: " + m.j.short(out))
	}
	return n, nil
}

// entries counts the scheduler entries of WatchZit (all of them, or one).
func (m *mt) entries(name string) (int64, error) {
	if name == "" {
		return m.number(`:put [:len [/system scheduler find where name~"^` + mtEntry + `"]]`)
	}
	return m.number(`:put [:len [/system scheduler find where name="` + name + `"]]`)
}

func (m *mt) disabled(qif string) (bool, error) {
	out, err := m.ask(`:put [/interface ethernet get [find where name=` + qif + `] disabled]`)
	if err != nil {
		return false, err
	}
	switch out {
	case "true", "yes":
		return true, nil
	case "false", "no":
		return false, nil
	}
	return false, errors.New("the device answered: " + m.j.short(out))
}

var mtVersion = regexp.MustCompile(`^([0-9]+\.[0-9]+[0-9a-z.]*)( \([a-z -]+\))?$`)

func (m *mt) version() (string, error) {
	out, err := m.ask(`:put [/system resource get version]`)
	if err != nil {
		return "", err
	}
	x := mtVersion.FindStringSubmatch(out)
	if x == nil {
		return "", errors.New("the device does not answer like RouterOS: " + m.j.short(out))
	}
	return x[1], nil
}

var mtUptime = regexp.MustCompile(`^(?:([0-9]+)y)?(?:([0-9]+)w)?(?:([0-9]+)d)?(?:([0-9]+):([0-9]+):([0-9]+)|(?:([0-9]+)h)?(?:([0-9]+)m)?(?:([0-9]+)s)?)$`)

func parseMTUptime(s string) (time.Duration, bool) {
	x := mtUptime.FindStringSubmatch(s)
	if x == nil || s == "" {
		return 0, false
	}
	var d time.Duration
	for i, u := range []time.Duration{365 * 24 * time.Hour, 7 * 24 * time.Hour, 24 * time.Hour, time.Hour, time.Minute, time.Second, time.Hour, time.Minute, time.Second} {
		n, _ := strconv.Atoi(x[i+1])
		d += time.Duration(n) * u
	}
	return d, true
}

func (m *mt) bootTime() (time.Time, error) {
	out, err := m.ask(`:put [/system resource get uptime]`)
	if err != nil {
		return time.Time{}, err
	}
	d, ok := parseMTUptime(out)
	if !ok {
		return time.Time{}, errors.New("the uptime cannot be read: " + m.j.short(out))
	}
	return time.Now().Add(-d), nil
}

// from is where the device sees this login come from.
func (m *mt) from() ([]netip.Addr, error) {
	out, err := m.ask(`:foreach i in=[/user active find where via="ssh"] do={:put ([/user active get $i address] . "|" . [/user active get $i name])}`)
	if err != nil {
		return nil, err
	}
	var as []netip.Addr
	for _, l := range strings.Split(out, "\n") {
		a, user, _ := strings.Cut(strings.TrimSpace(l), "|")
		if user != m.j.User {
			continue
		}
		ip, err := netip.ParseAddr(a)
		if err != nil {
			return nil, errors.New("the device does not tell where this login comes from")
		}
		as = append(as, ip.Unmap())
	}
	if len(as) == 0 {
		return nil, errors.New("the device does not tell where this login comes from")
	}
	return as, nil
}

// gateways are the active default gateways. A device that does not tell
// them just gives none.
func (m *mt) gateways() ([]netip.Addr, error) {
	out, err := m.ask(`:foreach i in=[/ip route find where dst-address=0.0.0.0/0 active=yes] do={:put [/ip route get $i gateway]}`)
	if err != nil {
		return nil, err
	}
	var as []netip.Addr
	for _, l := range strings.FieldsFunc(out, func(r rune) bool { return r == '\n' || r == ',' || r == ';' }) {
		a, _, _ := strings.Cut(strings.TrimSpace(l), "%")
		if ip, err := netip.ParseAddr(a); err == nil {
			as = append(as, ip.Unmap())
		}
	}
	return as, nil
}

func (j *Job) runMikroTik(ctx context.Context) Outcome {
	limit := j.Time.Conn
	if j.Op == Firmware { // checks and downloads on this connection
		limit += 2 * j.Time.Offer
	}
	m, err := j.mtOpen(ctx, limit)
	if err != nil {
		return unchanged("%v", err)
	}
	defer m.close()
	v, err := m.version()
	if err != nil {
		return unchanged("%v", err)
	}
	j.Log("connected: RouterOS %s", v)
	if n, err := m.entries(""); err != nil {
		return unchanged("%v", err)
	} else if n != 0 {
		return unchanged("a scheduler entry %s… of an earlier action is still on the device; check it and remove it there", mtEntry)
	}
	switch j.Op {
	case PortDisable, PortEnable:
		return j.mtPort(ctx, m)
	case Firmware:
		return j.mtFirmware(ctx, m, v)
	}
	if j.boot, err = m.bootTime(); err != nil {
		return unchanged("%v", err)
	}
	return j.mtReboot(ctx, m, j.Time.Boot, "")
}

func (j *Job) mtPort(ctx context.Context, m *mt) Outcome {
	q, err := mtQuote(j.If)
	if err != nil {
		return unchanged("the port name has characters that are not allowed")
	}
	if n, err := m.number(`:put [:len [/interface ethernet find where name=` + q + `]]`); err != nil {
		return unchanged("%v", err)
	} else if n != 1 {
		return unchanged("the device has no Ethernet port %s", j.If)
	}
	was, err := m.disabled(q)
	if err != nil {
		return unchanged("%v", err)
	}
	want := j.Op == PortDisable
	if was == want {
		return Outcome{Done, "The port " + j.If + " was already " + onOff(want) + "; nothing was changed."}
	}
	if !want {
		if err := j.still(ctx); err != nil {
			return unchanged("%v", err)
		}
		if err := m.do(`/interface ethernet enable [find where name=` + q + `]`); err != nil {
			j.Log("switching on: %v", err)
		} else {
			j.Log("port %s switched on", j.If)
		}
		m.close()
		return j.mtCheckOn(ctx, q)
	}

	from, err := m.from()
	if err != nil {
		return unchanged("%v", err)
	}
	gws, err := m.gateways()
	if err != nil {
		return unchanged("%v", err)
	}
	if err := j.Guard(ctx, Seen{from, gws}); err != nil {
		return unchanged("%v", err)
	}
	// the safety net first: the device puts the port back by itself
	name := mtEntry + strconv.FormatInt(j.ID, 10)
	event, err := mtQuote(`/interface ethernet enable [find where name=` + q + `]; /system scheduler remove [find where name="` + name + `"]`)
	if err != nil {
		return unchanged("%v", err)
	}
	end := time.Now().Add(j.Time.Safety)
	if err := j.Safety(ctx, fmt.Sprintf("the scheduler entry %s, which switches port %s on again at about %s and then removes itself", name, j.If, at(end))); err != nil {
		return unchanged("the safety entry cannot be stored")
	}
	if err := m.do(fmt.Sprintf(`/system scheduler add name="%s" interval=%dm policy=read,write comment="WatchZit safety net" on-event=%s`, name, SafetyMinutes, event)); err != nil {
		j.Log("adding the safety entry: %v", err)
		m.close()
		return j.mtSettle(ctx, q, name, end, false)
	}
	j.Log("safety entry %s added: it switches the port on again after %d minutes", name, SafetyMinutes)
	if !pause(ctx, j.Time.Settle) {
		return failed("stopped")
	}
	if n, err := m.entries(name); err != nil || n != 1 {
		j.Log("the safety entry is not on the device")
		m.close()
		return j.mtSettle(ctx, q, name, end, false)
	}
	if ctx.Err() != nil {
		return failed("stopped")
	}
	if err := m.do(`/interface ethernet disable [find where name=` + q + `]`); err != nil {
		j.Log("switching off: %v", err)
	} else {
		j.Log("port %s switched off; checking over a new connection", j.If)
	}
	m.close()
	return j.mtSettle(ctx, q, name, end, true)
}

func onOff(disabled bool) string {
	if disabled {
		return "off"
	}
	return "on"
}

// mtSettle proves over new connections that the device answers and takes
// the safety entry away, or waits until the entry has done its work.
func (j *Job) mtSettle(ctx context.Context, q, name string, end time.Time, sent bool) Outcome {
	for first := true; time.Now().Before(end.Add(j.Time.Grace)); first = false {
		if !first && !pause(ctx, j.Time.Retry) {
			break
		}
		o, err := j.mtSettleOnce(ctx, q, name, sent)
		if err == nil {
			j.cleared(ctx)
			return o
		}
		if ctx.Err() != nil {
			break
		}
		j.Log("checking: %v", err)
		if refused(err) {
			break
		}
	}
	return failed("The device could not be checked: the state of port %s is not known. The scheduler entry %s may still be on the device; it switches the port on again at about %s.", j.If, name, at(end))
}

func (j *Job) mtSettleOnce(ctx context.Context, q, name string, sent bool) (Outcome, error) {
	m, err := j.mtOpen(ctx, j.Time.Conn)
	if err != nil {
		return Outcome{}, err
	}
	defer m.close()
	off, err := m.disabled(q)
	if err != nil {
		return Outcome{}, err
	}
	n, err := m.entries(name)
	if err != nil {
		return Outcome{}, err
	}
	wasOff := off
	ran := n == 0 && sent // the entry removes itself when it ran
	if n != 0 {
		if err := m.do(`/system scheduler remove [find where name="` + name + `"]`); err != nil {
			return Outcome{}, fmt.Errorf("removing the safety entry: %w", err)
		}
		if n, err = m.entries(name); err != nil {
			return Outcome{}, err
		} else if n != 0 {
			return Outcome{}, errors.New("the safety entry is still there")
		}
		// it may have run just before it was removed
		if off, err = m.disabled(q); err != nil {
			return Outcome{}, err
		}
		j.Log("safety entry %s removed", name)
	}
	switch {
	case !sent && !off:
		return unchanged("the safety entry could not be added"), nil
	case !sent:
		return failed("The safety entry could not be added, so WatchZit did not switch the port %s off; it is off now for another reason.", j.If), nil
	case off:
		return Outcome{Done, "The port " + j.If + " is off and the device answers. The safety entry was removed."}, nil
	case ran || wasOff:
		return Outcome{Reverted, "The safety entry on the device switched the port " + j.If + " on again: the device did not answer in time while it was off."}, nil
	}
	return failed("The device did not switch the port %s off; it is on. The safety entry was removed.", j.If), nil
}

// mtCheckOn checks over a new connection that the port is on.
func (j *Job) mtCheckOn(ctx context.Context, q string) Outcome {
	var err error
	for i := 0; i < 4; i++ {
		if i > 0 && !pause(ctx, j.Time.Retry) {
			break
		}
		var m *mt
		if m, err = j.mtOpen(ctx, j.Time.Conn); err != nil {
			if refused(err) {
				break
			}
			continue
		}
		var off bool
		off, err = m.disabled(q)
		m.close()
		if err != nil {
			continue
		}
		if off {
			return failed("The device did not switch the port %s on; it is still off.", j.If)
		}
		return Outcome{Done, "The port " + j.If + " is on."}
	}
	return failed("The port %s was switched on, but the device could not be checked afterwards: %v.", j.If, err)
}

// ---- restart

var (
	yesNo = regexp.MustCompile(`(?i)\[y/n\]\s*:?\s*$`)
	// answers of a command that was not accepted
	notAccepted = regexp.MustCompile(`(?i)(failure:|not enough permissions|bad command|expected |syntax error|no such |input does not match|invalid )`)
)

// restart sends the restart; RouterOS asks "Reboot, yes? [y/N]:" only in a
// terminal, but the question is answered here too if it comes.
func (m *mt) restart(ctx context.Context) error {
	s, err := m.c.NewSession()
	if err != nil {
		return err
	}
	defer s.Close()
	in, err := s.StdinPipe()
	if err != nil {
		return err
	}
	scr := newScreen(maxAnswer, m.close)
	s.Stdout, s.Stderr = scr, scr
	if err := s.Start(`/system reboot`); err != nil {
		return err
	}
	go func() { _ = s.Wait(); scr.end() }()
	answered := false
	scr.wait(ctx, m.j.Time.Command/4, m.j.Time.Quiet, func(bool) bool {
		if !answered && yesNo.MatchString(scr.since(max(0, scr.len()-256))) {
			answered = true
			_, _ = io.WriteString(in, "y\n")
		}
		return false
	})
	if out := scr.since(0); notAccepted.MatchString(out) {
		return errors.New("the device answered: " + m.j.short(out))
	}
	return nil // whether it restarted shows its uptime
}

// mtReboot restarts the device and waits for it; version is what must run
// afterwards ("" = any).
func (j *Job) mtReboot(ctx context.Context, m *mt, limit time.Duration, version string) Outcome {
	if version == "" { // else the download was the first change
		if err := j.still(ctx); err != nil {
			return unchanged("%v", err)
		}
	}
	sent := time.Now()
	if err := m.restart(ctx); err != nil {
		if version != "" {
			return failed("The device did not accept the restart (%v). RouterOS %s is downloaded and will be installed at its next restart.", err, version)
		}
		return unchanged("the device did not accept the restart (%v)", err)
	}
	m.close()
	j.Log("restart sent; waiting for the device")
	o, back := j.waitBoot(ctx, sent, limit, 20*time.Second, func(ctx context.Context) (time.Time, string, error) {
		m, err := j.mtOpen(ctx, j.Time.Conn)
		if err != nil {
			return time.Time{}, "", err
		}
		defer m.close()
		b, err := m.bootTime()
		if err != nil {
			return b, "", err
		}
		v, err := m.version()
		return b, v, err
	})
	if version == "" || back == "" {
		return o
	}
	j.cleared(ctx)
	if back != version {
		return failed("The device restarted but runs RouterOS %s, not %s. There is no automatic way back; look at the device's log.", back, version)
	}
	return Outcome{Done, "RouterOS " + version + " is installed and the device answers. There is no automatic way back to the version before."}
}

// waitBoot waits until the device has started again: its start time, worked
// out from the uptime, moved by more than slack. back is the version it
// answers with ("" = it did not come back).
func (j *Job) waitBoot(ctx context.Context, sent time.Time, limit, slack time.Duration, look func(context.Context) (time.Time, string, error)) (o Outcome, back string) {
	var err error
	for time.Since(sent) < limit {
		if !pause(ctx, j.Time.Retry) {
			return failed("stopped"), ""
		}
		var b time.Time
		var v string
		b, v, err = look(ctx)
		if err != nil {
			if refused(err) {
				break
			}
			continue
		}
		if b.Sub(j.boot) > slack {
			j.Log("the device started again")
			return Outcome{Done, "The device restarted and answers again."}, v
		}
		if time.Since(sent) > j.Time.Notice {
			return failed("The device answers but did not restart."), ""
		}
	}
	if err != nil {
		j.Log("last attempt: %v", err)
	}
	return failed("The restart was sent, but the device could not be reached again. There is no automatic way back; check it on site."), ""
}

// ---- RouterOS update

func (j *Job) mtFirmware(ctx context.Context, m *mt, installed string) Outcome {
	free, err := m.number(`:put [/system resource get free-hdd-space]`)
	if err != nil {
		return unchanged("the free space cannot be read (%v)", err)
	}
	if free < minFree {
		return unchanged("the device has only %d MiB free, an update needs %d MiB", free>>20, minFree>>20)
	}
	if err := m.plain(`/system package update check-for-updates once`); err != nil {
		return unchanged("the check for a new version failed (%v)", err)
	}
	status, latest := "", ""
	if !j.poll(ctx, func() (bool, error) {
		if status, err = m.ask(`:put [/system package update get status]`); err != nil {
			return false, err
		}
		if latest, err = m.ask(`:put [/system package update get latest-version]`); err != nil {
			return false, err
		}
		l := strings.ToLower(status)
		return !strings.Contains(l, "finding") && !strings.Contains(l, "checking") && status != "", nil
	}) {
		return unchanged("the check for a new version did not end (%s)", j.short(status))
	}
	j.Log("installed %s, offered %s: %s", installed, j.short(latest), j.short(status))
	switch {
	case !strings.Contains(strings.ToLower(status), "new version is available"), !ValidVersion(latest):
		return unchanged("the device offers no new version (%s)", j.short(status))
	case j.Version != "" && j.Version != latest:
		return unchanged("the device offers RouterOS %s, not %s", latest, j.Version)
	case !newer(latest, installed):
		return unchanged("RouterOS %s is not newer than %s", latest, installed)
	case major(latest) != major(installed):
		return unchanged("an update from RouterOS %s to %s changes the major version; do that by hand", installed, latest)
	}
	if j.boot, err = m.bootTime(); err != nil {
		return unchanged("%v", err)
	}
	if err := j.still(ctx); err != nil {
		return unchanged("%v", err)
	}
	if err := j.Safety(ctx, "the downloaded RouterOS "+latest+", which is installed when the device restarts next"); err != nil {
		return unchanged("the state cannot be stored")
	}
	if err := m.plain(`/system package update download`); err != nil {
		return failed("The download of RouterOS %s failed (%v). The device was not restarted. If a package was downloaded, it is installed at the next restart: look under Files.", latest, err)
	}
	if !j.poll(ctx, func() (bool, error) {
		if status, err = m.ask(`:put [/system package update get status]`); err != nil {
			return false, err
		}
		l := strings.ToLower(status)
		if strings.Contains(l, "error") || strings.Contains(l, "fail") || strings.Contains(l, "not enough") {
			return false, errors.New(j.short(status))
		}
		return strings.Contains(l, "downloaded, please reboot"), nil
	}) {
		return failed("RouterOS %s was not downloaded completely (%s). The device was not restarted. If a package was downloaded, it is installed at the next restart: look under Files.", latest, j.short(status))
	}
	j.Log("RouterOS %s downloaded", latest)
	return j.mtReboot(ctx, m, j.Time.Update, latest)
}

// poll asks until done is true, an error comes or Offer is over.
func (j *Job) poll(ctx context.Context, done func() (bool, error)) bool {
	for end := time.Now().Add(j.Time.Offer); time.Now().Before(end); {
		ok, err := done()
		if ok || err != nil {
			return ok
		}
		if !pause(ctx, j.Time.Settle) {
			return false
		}
	}
	return false
}

func major(v string) string { m, _, _ := strings.Cut(v, "."); return m }

var versionParts = regexp.MustCompile(`^([0-9]+)\.([0-9]+)(?:\.([0-9]+))?(?:(alpha|beta|rc)([0-9]+))?$`)

// newer tells whether RouterOS version a is newer than b; a version that
// cannot be read is not.
func newer(a, b string) bool {
	x, y := versionParts.FindStringSubmatch(a), versionParts.FindStringSubmatch(b)
	if x == nil || y == nil {
		return false
	}
	stage := map[string]int{"alpha": 0, "beta": 1, "rc": 2, "": 3}
	key := func(m []string) [5]int {
		n := func(s string) int { v, _ := strconv.Atoi(s); return v }
		return [5]int{n(m[1]), n(m[2]), n(m[3]), stage[m[4]], n(m[5])}
	}
	p, q := key(x), key(y)
	for i := range p {
		if p[i] != q[i] {
			return p[i] > q[i]
		}
	}
	return false
}
