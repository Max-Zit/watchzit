package checks

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"time"

	"github.com/max-zit/watchzit/internal/store"
)

// NTP asks the device's NTP server for the time (one SNTP request, RFC
// 4330) and compares it with the console's clock: offset, stratum and
// round trip. A server that is not synchronised itself (stratum 16 or the
// alarm leap indicator) counts as down.
func NTP(ctx context.Context, p store.CheckParams, t Target) Result {
	addr := netip.AddrPortFrom(t.Addr, uint16(p.Port)) // #nosec G115 -- port is 1–65535
	r, err := QueryNTP(firstHalf(ctx), addr, time.Now)
	if errors.Is(err, errNoNTP) && ctx.Err() == nil { // one lost packet is no server that is down
		r, err = QueryNTP(ctx, addr, time.Now)
	}
	if err != nil {
		return fail("%v", err)
	}
	res := Result{Values: map[string]float64{
		"clock_offset_s": math.Round(math.Abs(r.Offset.Seconds())*1000) / 1000,
		"response_ms":    math.Round(float64(r.Delay)/float64(time.Millisecond)*100) / 100,
	}}
	if r.Stratum > 0 {
		res.Values["stratum"] = float64(r.Stratum)
	}
	res.Text = fmt.Sprintf("clock %s, stratum %d, %.1f ms", offsetText(r.Offset), r.Stratum, float64(r.Delay)/float64(time.Millisecond))
	switch {
	case r.Stratum == 0 || r.Stratum >= 16 || r.Leap == 3:
		res.Text = "the NTP server is not synchronised itself · " + res.Text
	default:
		res.Up = true
	}
	return res
}

// NTPReading is one answer of an NTP server.
type NTPReading struct {
	Offset  time.Duration // server clock minus ours
	Delay   time.Duration // round trip without the server's own time
	Stratum int
	Leap    int // 3 = not synchronised
}

// ntpEpoch is where NTP time stamps start.
var ntpEpoch = time.Date(1900, 1, 1, 0, 0, 0, 0, time.UTC)

// ntpTime reads a time stamp; 0 means "not set" (it would otherwise land
// in era 1, 2036), so it is no time, as in snmpmon.NTPTime.
func ntpTime(b []byte) (time.Time, bool) {
	sec := binary.BigEndian.Uint32(b[:4])
	frac := binary.BigEndian.Uint32(b[4:8])
	if sec == 0 && frac == 0 {
		return time.Time{}, false
	}
	t := ntpEpoch.Add(time.Duration(sec) * time.Second).Add(time.Duration(uint64(frac) * uint64(time.Second) >> 32)) // #nosec G115 -- < 1 s
	if sec < 0x80000000 {
		t = t.Add(1 << 32 * time.Second) // era 1, after 2036
	}
	return t, true
}

var errNoNTP = errors.New("no answer from the NTP server (UDP port, firewall)")

// QueryNTP sends one client request; the transmit time stamp is random
// (the answer must echo it) and the times are taken from now.
func QueryNTP(ctx context.Context, addr netip.AddrPort, now func() time.Time) (NTPReading, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", addr.String())
	if err != nil {
		return NTPReading{}, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	}
	req := make([]byte, 48)
	req[0] = 0x23 // no leap warning, version 4, client
	if _, err := rand.Read(req[40:48]); err != nil {
		return NTPReading{}, err
	}
	t1 := now()
	if _, err := conn.Write(req); err != nil {
		return NTPReading{}, errors.New(shortErr(err))
	}
	buf := make([]byte, 512)
	for {
		n, err := conn.Read(buf)
		t4 := now()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return NTPReading{}, errNoNTP
			}
			return NTPReading{}, errors.New(shortErr(err))
		}
		r, ok := parseNTP(buf[:n], req[40:48], t1, t4)
		if ok {
			return r, nil
		}
	}
}

// parseNTP checks and reads a server answer to the request whose transmit
// time stamp was nonce.
func parseNTP(b, nonce []byte, t1, t4 time.Time) (NTPReading, bool) {
	if len(b) < 48 {
		return NTPReading{}, false
	}
	mode, version := b[0]&7, (b[0]>>3)&7
	if (mode != 4 && mode != 5) || version < 3 || version > 4 || string(b[24:32]) != string(nonce) {
		return NTPReading{}, false
	}
	r := NTPReading{Stratum: int(b[1]), Leap: int(b[0] >> 6)}
	if r.Stratum == 0 {
		return r, true // kiss-o'-death: the server refuses to say
	}
	t2, ok2 := ntpTime(b[32:40])
	t3, ok3 := ntpTime(b[40:48])
	if !ok2 || !ok3 || t3.Before(t2) {
		return NTPReading{}, false
	}
	r.Offset = (t2.Sub(t1) + t3.Sub(t4)) / 2
	r.Delay = max(t4.Sub(t1)-t3.Sub(t2), 0)
	return r, true
}

// offsetText writes a clock offset with its sign: "+0.4 s", "−3 min 2 s".
func offsetText(d time.Duration) string {
	sign := "+"
	if d < 0 {
		sign = "−"
	}
	s := math.Abs(d.Seconds())
	switch {
	case s < 10:
		return fmt.Sprintf("%s%.3f s", sign, s)
	case s < 120:
		return fmt.Sprintf("%s%.0f s", sign, s)
	case s < 7200:
		return fmt.Sprintf("%s%d min %d s", sign, int(s)/60, int(s)%60)
	}
	return fmt.Sprintf("%s%.1f h", sign, s/3600)
}
