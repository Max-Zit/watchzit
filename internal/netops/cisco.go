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

	"github.com/max-zit/watchzit/internal/cfgbackup"
)

// Cisco IOS: a change needs the interactive shell (an SSH exec takes one
// command). Every line is sent alone, its echo and the next prompt are
// awaited, and a question that is not expected ends the action.

type ios struct {
	j     *Job
	in    io.WriteCloser
	scr   *screen
	host  string // the prompt without its last character
	close func()
}

var iosPrompt = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]{0,62})([>#])\s*$`)

// Prompts a command may end with.
type promptKind int

const (
	atExec promptKind = iota
	atConfig
	atInterface
)

func (j *Job) iosOpen(ctx context.Context) (*ios, error) {
	c, done, err := j.dial(ctx, j.Time.Conn)
	if err != nil {
		return nil, err
	}
	x := &ios{j: j, scr: newScreen(maxShell, done), close: done}
	if err := x.start(ctx, c); err != nil {
		done()
		return nil, err
	}
	return x, nil
}

func (x *ios) start(ctx context.Context, c *ssh.Client) error {
	s, err := c.NewSession()
	if err != nil {
		return err
	}
	if x.in, err = s.StdinPipe(); err != nil {
		return err
	}
	s.Stdout, s.Stderr = x.scr, x.scr
	if err := s.RequestPty("vt100", 100, 250, ssh.TerminalModes{ssh.ECHO: 1}); err != nil {
		return err
	}
	if err := s.Shell(); err != nil {
		return err
	}
	go func() { _ = s.Wait(); x.scr.end() }()
	mode := ""
	if !x.scr.wait(ctx, x.j.Time.Command, x.j.Time.Quiet, func(quiet bool) bool {
		m := iosPrompt.FindStringSubmatch(lastLine(x.scr.since(max(0, x.scr.len()-1024))))
		if m == nil || !quiet {
			return false
		}
		x.host, mode = m[1], m[2]
		return true
	}) {
		return errors.New("the device shows no command prompt")
	}
	if mode != "#" {
		return errors.New("the login has no privilege level 15")
	}
	_, err = x.run(ctx, "terminal length 0", atExec)
	return err
}

func lastLine(s string) string {
	s = strings.ReplaceAll(s, "\r", "\n")
	return s[strings.LastIndexByte(s, '\n')+1:]
}

// prompt matches a line that is only the prompt of a mode (IOS shortens
// long names in the configuration modes).
func (x *ios) prompt(k promptKind) *regexp.Regexp {
	switch k {
	case atConfig:
		return regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(x.host[:min(len(x.host), 8)]) + `\S*\(config\)#\s*$`)
	case atInterface:
		return regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(x.host[:min(len(x.host), 8)]) + `\S*\(config-if\)#\s*$`)
	}
	return regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(x.host) + `#\s*$`)
}

// iosAnswers are the questions WatchZit answers. The configuration is
// known to be saved when they come, so "Save?" is a no.
var iosAnswers = []struct {
	q      *regexp.Regexp
	answer string
}{
	{regexp.MustCompile(`(?i)save\? \[yes/no\]:\s*$`), "no\n"},
	{regexp.MustCompile(`(?i)proceed with reload\? \[confirm\]\s*$`), "\n"},
}

var iosQuestion = regexp.MustCompile(`(?i)(\[confirm\]|\[yes/no\]:?|\[y/n\]:?|\?|\]\?)\s*$`)

var errClosed = errors.New("the device closed the connection")

// send sends one line and returns what came between its echo and the
// prompt. Questions are answered only with reload set; then the end of the
// connection is errClosed.
func (x *ios) send(ctx context.Context, line string, k promptKind, reload bool) (string, error) {
	from := x.scr.len()
	if _, err := io.WriteString(x.in, line+"\n"); err != nil {
		return "", err
	}
	re := x.prompt(k)
	start, stop, asked := -1, -1, 0
	var bad error
	ok := x.scr.wait(ctx, x.j.Time.Command, x.j.Time.Quiet, func(quiet bool) bool {
		if start < 0 {
			i := strings.Index(x.scr.part(from, 64<<10), line) // broadcasts may come first
			if i < 0 {
				return false
			}
			start = from + i + len(line)
		}
		// the prompt is near the end, also after a long output
		off := max(start, x.scr.len()-4096)
		tail := strings.ReplaceAll(x.scr.since(off), "\r", " ")
		if m := re.FindStringIndex(tail); m != nil && (off == start || m[0] > 0) {
			stop = off + m[0]
			return true
		}
		if l := lastLine(x.scr.since(off)); quiet && iosQuestion.MatchString(strings.TrimRight(l, " ")) && off+len(tail) > asked {
			for _, a := range iosAnswers {
				if reload && a.q.MatchString(l) {
					asked = off + len(tail)
					_, bad = io.WriteString(x.in, a.answer)
					return bad != nil
				}
			}
			bad = errors.New("the device asks something unexpected: " + x.j.short(l))
			return true
		}
		return false
	})
	switch {
	case bad != nil:
		return "", bad
	case x.scr.tooMuch():
		return "", errTooMuch
	case !ok && ctx.Err() != nil:
		return "", ctx.Err()
	case !ok && start >= 0 && x.scr.isClosed():
		return x.scr.since(start), errClosed
	case !ok:
		return "", errors.New("the device did not finish the command " + line)
	}
	return strings.ReplaceAll(x.scr.since(start)[:stop-start], "\r", ""), nil
}

// run sends a line that must not be refused ("% Invalid input …").
func (x *ios) run(ctx context.Context, line string, k promptKind) (string, error) {
	out, err := x.send(ctx, line, k, false)
	if err != nil {
		return "", err
	}
	if e := x.refusal(out); e != "" {
		return "", errors.New("the device answered: " + e)
	}
	return out, nil
}

// refusal finds a refusal ("% Invalid input …"); it comes first, and a
// long output (a banner in a configuration) may have such lines too.
func (x *ios) refusal(out string) string {
	n := 0
	for l := range strings.Lines(out) {
		if n++; n > 6 {
			break
		}
		if strings.HasPrefix(strings.TrimSpace(l), "%") {
			return x.j.short(l)
		}
	}
	return ""
}

var iosUptime = regexp.MustCompile(`(?m)^\S+ uptime is (.+?)\s*$`)

func parseIOSUptime(s string) (time.Duration, bool) {
	units := map[string]time.Duration{"year": 365 * 24 * time.Hour, "week": 7 * 24 * time.Hour, "day": 24 * time.Hour, "hour": time.Hour, "minute": time.Minute}
	var d time.Duration
	for _, p := range strings.Split(s, ",") {
		n, u, ok := strings.Cut(strings.TrimSpace(p), " ")
		v, err := strconv.Atoi(n)
		unit, known := units[strings.TrimSuffix(u, "s")]
		if !ok || err != nil || !known || v < 0 {
			return 0, false
		}
		d += time.Duration(v) * unit
	}
	return d, true
}

// system checks that this is IOS and returns when it started.
func (x *ios) system(ctx context.Context) (time.Time, error) {
	out, err := x.run(ctx, "show version", atExec)
	if err != nil {
		return time.Time{}, err
	}
	if !strings.Contains(out, "Cisco IOS Software") || strings.Contains(out, "IOS XR") {
		return time.Time{}, errors.New("the device does not answer like Cisco IOS")
	}
	m := iosUptime.FindStringSubmatch(out)
	if m == nil {
		return time.Time{}, errors.New("the uptime cannot be read")
	}
	d, ok := parseIOSUptime(m[1])
	if !ok {
		return time.Time{}, errors.New("the uptime cannot be read: " + x.j.short(m[1]))
	}
	return time.Now().Add(-d), nil
}

var (
	noReload  = regexp.MustCompile(`(?i)no reload is scheduled`)
	hasReload = regexp.MustCompile(`(?i)reload scheduled (for|in) `)
)

// pending tells whether a restart is scheduled.
func (x *ios) pending(ctx context.Context) (bool, error) {
	out, err := x.run(ctx, "show reload", atExec)
	switch {
	case err != nil:
		return false, err
	case hasReload.MatchString(out):
		return true, nil
	case noReload.MatchString(out):
		return false, nil
	}
	return false, errors.New("the device does not tell whether a restart is scheduled: " + x.j.short(out))
}

// saved compares the running with the startup configuration.
func (x *ios) saved(ctx context.Context) (bool, error) {
	run, err := x.run(ctx, "show running-config", atExec)
	if err != nil {
		return false, err
	}
	start, err := x.send(ctx, "show startup-config", atExec, false)
	if err != nil {
		return false, err
	}
	if !cfgbackup.Complete(Cisco, run) {
		return false, errors.New("the running configuration cannot be read completely")
	}
	return cfgbackup.Complete(Cisco, start) && iosPlain(run) == iosPlain(start), nil
}

var (
	iosUsing = regexp.MustCompile(`^Using \d+ out of \d+ bytes`)
	iosHex   = regexp.MustCompile(`^\s+([0-9A-F]{2,8}\s+)*[0-9A-F]{2,8}$`)
)

// iosPlain leaves out what differs between the running and the startup
// configuration although nothing was changed: headers, the clock drift of
// old images, and certificates (the startup configuration only names the
// file they are in).
func iosPlain(s string) string {
	var out []string
	chain := false
	for _, l := range strings.Split(cfgbackup.Normalize(Cisco, s), "\n") {
		if !strings.HasPrefix(l, " ") && strings.TrimSpace(l) != "" && strings.TrimSpace(l) != "quit" {
			chain = strings.HasPrefix(l, "crypto pki certificate chain ")
		}
		t := strings.TrimSpace(l)
		switch {
		case t == "" || t == "!" || iosUsing.MatchString(l) || strings.HasPrefix(l, "ntp clock-period "):
			continue
		case chain && (t == "quit" || iosHex.MatchString(l)):
			continue
		case chain:
			l, _, _ = strings.Cut(l, " nvram:")
		}
		out = append(out, strings.TrimRight(l, " "))
	}
	return strings.Join(out, "\n")
}

// down reads whether a port is shut down in the running configuration.
func (x *ios) down(ctx context.Context) (bool, error) {
	out, err := x.run(ctx, "show running-config interface "+x.j.If, atExec)
	if err != nil {
		return false, err
	}
	found, off := 0, false
	for l := range strings.Lines(out) {
		l = strings.TrimRight(l, " \n")
		if n, ok := strings.CutPrefix(l, "interface "); ok {
			if !cfgbackup.SameCiscoPort(n, x.j.If) {
				return false, errors.New("the device shows another port: " + x.j.short(n))
			}
			found++
		}
		off = off || l == " shutdown"
	}
	if found != 1 {
		return false, errors.New("the device has no port " + x.j.If)
	}
	return off, nil
}

// from is where the device sees this login come from: the line of
// "show users" with the asterisk.
func (x *ios) from(ctx context.Context) ([]netip.Addr, error) {
	out, err := x.run(ctx, "show users", atExec)
	if err != nil {
		return nil, err
	}
	var as []netip.Addr
	for l := range strings.Lines(out) {
		if !strings.HasPrefix(l, "*") {
			continue
		}
		f := strings.Fields(l)
		ip, err := netip.ParseAddr(f[len(f)-1])
		if err != nil {
			return nil, errors.New("the device does not tell where this login comes from")
		}
		as = append(as, ip.Unmap())
	}
	if len(as) != 1 {
		return nil, errors.New("the device does not tell where this login comes from")
	}
	return as, nil
}

var iosGateway = regexp.MustCompile(`(?m)^(?:Default gateway is|Gateway of last resort is) ([0-9.]+)`)

// gateways is the default gateway, also one from DHCP. A device that does
// not tell it just gives none.
func (x *ios) gateways(ctx context.Context) ([]netip.Addr, error) {
	out, err := x.send(ctx, "show ip route | include Default gateway|Gateway of last resort", atExec, false)
	if err != nil {
		return nil, err
	}
	var as []netip.Addr
	for _, m := range iosGateway.FindAllStringSubmatch(out, -1) {
		if ip, err := netip.ParseAddr(m[1]); err == nil {
			as = append(as, ip)
		}
	}
	return as, nil
}

// apply changes the port in one go. armed: right before it is shut down the
// restart must still be scheduled (somebody else may have cancelled it).
func (x *ios) apply(ctx context.Context, cmd string, armed bool) error {
	if _, err := x.run(ctx, "configure terminal", atConfig); err != nil {
		return err
	}
	if _, err := x.run(ctx, "interface "+x.j.If, atInterface); err != nil {
		return err
	}
	if armed {
		out, err := x.run(ctx, "do show reload", atInterface)
		if err != nil {
			return err
		}
		if !hasReload.MatchString(out) {
			return errors.New("the restart is not scheduled any more: " + x.j.short(out))
		}
	}
	if _, err := x.run(ctx, cmd, atInterface); err != nil {
		return err
	}
	_, err := x.run(ctx, "end", atExec)
	return err
}

// save writes the running configuration to the startup configuration.
func (x *ios) save(ctx context.Context) error {
	out, err := x.run(ctx, "write memory", atExec)
	if err != nil {
		return err
	}
	if !strings.Contains(out, "[OK]") {
		return errors.New("the device answered: " + x.j.short(out))
	}
	return nil
}

func (j *Job) runCisco(ctx context.Context) Outcome {
	x, err := j.iosOpen(ctx)
	if err != nil {
		return unchanged("%v", err)
	}
	defer x.close()
	if j.boot, err = x.system(ctx); err != nil {
		return unchanged("%v", err)
	}
	j.Log("connected: Cisco IOS")
	if p, err := x.pending(ctx); err != nil {
		return unchanged("%v", err)
	} else if p {
		return unchanged("a restart is already scheduled on the device (show reload)")
	}
	if ok, err := x.saved(ctx); err != nil {
		return unchanged("%v", err)
	} else if !ok {
		return unchanged("the running configuration is not saved (it differs from the startup configuration), and a restart would lose the difference; save it on the device first (write memory)")
	}
	j.Log("the running and the startup configuration are the same")
	if j.Op == PortDisable || j.Op == PortEnable {
		return j.iosPort(ctx, x)
	}
	return j.iosReboot(ctx, x)
}

func (j *Job) iosPort(ctx context.Context, x *ios) Outcome {
	was, err := x.down(ctx)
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
		if err := x.apply(ctx, "no shutdown", false); err != nil {
			j.Log("switching on: %v", err)
		} else {
			j.Log("port %s switched on", j.If)
		}
		x.close()
		return j.iosCheckOn(ctx)
	}

	from, err := x.from(ctx)
	if err != nil {
		return unchanged("%v", err)
	}
	gws, err := x.gateways(ctx)
	if err != nil {
		return unchanged("%v", err)
	}
	if err := j.Guard(ctx, Seen{from, gws}); err != nil {
		return unchanged("%v", err)
	}
	// a restart scheduled by somebody else meanwhile would be cancelled later
	if p, err := x.pending(ctx); err != nil {
		return unchanged("%v", err)
	} else if p {
		return unchanged("a restart is already scheduled on the device (show reload)")
	}
	// the safety net first: a restart brings the saved configuration back
	end := time.Now().Add(j.Time.Safety)
	if err := j.Safety(ctx, fmt.Sprintf("a scheduled restart (reload in %d): the device restarts at about %s with its saved configuration, in which port %s is on; \"reload cancel\" stops it", SafetyMinutes, at(end), j.If)); err != nil {
		return unchanged("the safety net cannot be stored")
	}
	_, err = x.send(ctx, "reload in "+strconv.Itoa(SafetyMinutes), atExec, true)
	ready := false
	if err == nil {
		ready, err = x.pending(ctx)
	}
	if !ready {
		j.Log("scheduling the restart: %v", err)
		x.close()
		return j.iosSettle(ctx, end, false)
	}
	j.Log("safety net: the device restarts in %d minutes unless WatchZit cancels it", SafetyMinutes)
	if ctx.Err() != nil {
		return failed("stopped")
	}
	if err := x.apply(ctx, "shutdown", true); err != nil {
		j.Log("switching off: %v", err)
	} else {
		j.Log("port %s switched off; checking over a new connection", j.If)
	}
	x.close()
	return j.iosSettle(ctx, end, true)
}

// iosSettle proves over new connections that the device answers, cancels
// the restart and saves, or waits until the device has restarted.
func (j *Job) iosSettle(ctx context.Context, end time.Time, sent bool) Outcome {
	for first := true; time.Now().Before(end.Add(j.Time.Boot)); first = false {
		if !first && !pause(ctx, j.Time.Retry) {
			break
		}
		o, err := j.iosSettleOnce(ctx, sent)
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
	return failed("The device could not be checked: the state of port %s is not known. A restart may still be scheduled on the device for about %s; it brings the saved configuration back, in which the port is on.", j.If, at(end))
}

func (j *Job) iosSettleOnce(ctx context.Context, sent bool) (Outcome, error) {
	x, err := j.iosOpen(ctx)
	if err != nil {
		return Outcome{}, err
	}
	defer x.close()
	boot, err := x.system(ctx)
	if err != nil {
		return Outcome{}, err
	}
	p, err := x.pending(ctx)
	if err != nil {
		return Outcome{}, err
	}
	if p {
		if _, err := x.send(ctx, "reload cancel", atExec, false); err != nil {
			return Outcome{}, fmt.Errorf("cancelling the restart: %w", err)
		}
		if p, err = x.pending(ctx); err != nil {
			return Outcome{}, err
		} else if p {
			return Outcome{}, errors.New("the restart is still scheduled")
		}
		j.Log("scheduled restart cancelled")
	}
	off, err := x.down(ctx)
	if err != nil {
		return Outcome{}, err
	}
	restarted := boot.Sub(j.boot) > 2*time.Minute
	switch {
	case !off && restarted:
		return Outcome{Reverted, "The device restarted with its saved configuration and the port " + j.If + " is on again: it did not answer in time while the port was off."}, nil
	case !sent && !off:
		return unchanged("the safety net (reload in) could not be set"), nil
	case !sent:
		return failed("The safety net could not be set, so WatchZit did not switch the port %s off; it is off now for another reason.", j.If), nil
	case !off:
		return failed("The device did not switch the port %s off; it is on. The scheduled restart was cancelled.", j.If), nil
	}
	if err := x.save(ctx); err != nil {
		j.Log("saving: %v", err)
		return failed("The port %s is off and the scheduled restart was cancelled, but the configuration could not be saved: after a restart the port is on again.", j.If), nil
	}
	return Outcome{Done, "The port " + j.If + " is off, the device answers, and the configuration is saved. The scheduled restart was cancelled."}, nil
}

// iosCheckOn checks over a new connection that the port is on, and saves.
func (j *Job) iosCheckOn(ctx context.Context) Outcome {
	var err error
	for i := 0; i < 4; i++ {
		if i > 0 && !pause(ctx, j.Time.Retry) {
			break
		}
		var x *ios
		if x, err = j.iosOpen(ctx); err != nil {
			if refused(err) {
				break
			}
			continue
		}
		var off bool
		if off, err = x.down(ctx); err != nil {
			x.close()
			continue
		}
		if off {
			x.close()
			return failed("The device did not switch the port %s on; it is still off.", j.If)
		}
		err = x.save(ctx)
		x.close()
		if err != nil {
			j.Log("saving: %v", err)
			return failed("The port %s is on, but the configuration could not be saved: after a restart the port is off again.", j.If)
		}
		return Outcome{Done, "The port " + j.If + " is on and the configuration is saved."}
	}
	return failed("The port %s was switched on, but the device could not be checked afterwards: %v.", j.If, err)
}

func (j *Job) iosReboot(ctx context.Context, x *ios) Outcome {
	if err := j.still(ctx); err != nil {
		return unchanged("%v", err)
	}
	sent := time.Now()
	if out, err := x.send(ctx, "reload", atExec, true); err == nil {
		return unchanged("the device did not accept the restart (%s)", j.short(out))
	} else if !errors.Is(err, errClosed) {
		if ctx.Err() != nil {
			return failed("stopped")
		}
		// not certain that it does not restart: look at the uptime
		j.Log("restart: %v", err)
	}
	x.close()
	j.Log("restart sent; waiting for the device")
	o, _ := j.waitBoot(ctx, sent, j.Time.Boot, 2*time.Minute, func(ctx context.Context) (time.Time, string, error) {
		x, err := j.iosOpen(ctx)
		if err != nil {
			return time.Time{}, "", err
		}
		defer x.close()
		b, err := x.system(ctx)
		return b, "", err
	})
	return o
}
