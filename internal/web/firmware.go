package web

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

// The newest firmware of network devices (Settings → Updates and server).
// Only MikroTik has a public list that needs no account: the upgrade
// channel files its own devices read. Off by default, because a console on
// site must not call the internet unasked. When on, the console asks for
// the newest stable RouterOS 7 once a day (after a failure every six
// hours), the same request from every console: nothing in it tells about
// this console or its devices. No other maker is asked; their newest
// version stays unknown.

const (
	settingFirmware      = "firmware_latest"
	settingFirmwareCheck = "firmware_check"

	// the file holds the version and its release time: "7.25.3 1796645366"
	routerOSURL     = "https://upgrade.mikrotik.com/routeros/NEWESTa7.stable"
	firmwareSource  = "mikrotik-stable"
	firmwareEvery   = 24 * time.Hour
	firmwareRetry   = 6 * time.Hour
	firmwareMaxBody = 200
)

// FirmwareSettings: whether the console looks up the newest firmware.
type FirmwareSettings struct {
	Enabled bool `json:"enabled"`
}

// firmwareCheck is the last look-up, kept across restarts so a restart or
// switching the setting off and on asks no more often.
type firmwareCheck struct {
	Tried   time.Time `json:"tried"`
	Checked time.Time `json:"checked,omitzero"` // the last one that worked
	Version string    `json:"version,omitempty"`
	Err     string    `json:"err,omitempty"`
}

func (s *Server) firmwareSettings(ctx context.Context) (f FirmwareSettings) {
	if err := s.store.GetSetting(ctx, settingFirmware, &f); err != nil {
		return FirmwareSettings{}
	}
	return f
}

func (s *Server) lastFirmwareCheck(ctx context.Context) (c firmwareCheck) {
	_ = s.store.GetSetting(ctx, settingFirmwareCheck, &c)
	return c
}

var reRouterOS = regexp.MustCompile(`^(7\.\d{1,3}(?:\.\d{1,3})?) \d{9,11}$`)

// parseRouterOS reads an upgrade channel file; anything but a plain
// RouterOS 7 version and a time is refused.
func parseRouterOS(b []byte) (string, error) {
	m := reRouterOS.FindStringSubmatch(strings.TrimSuffix(string(b), "\n"))
	if m == nil {
		return "", fmt.Errorf("%q is not a RouterOS version", b[:min(len(b), 40)])
	}
	return m[1], nil
}

func (s *Server) fetchRouterOS(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, routerOSURL, nil)
	if err != nil {
		return "", err
	}
	r.Header.Set("User-Agent", "WatchZit")
	c := &http.Client{Transport: s.FirmwareTransport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }} // only this host
	resp, err := c.Do(r)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("the server answered %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, firmwareMaxBody+1))
	if err != nil {
		return "", err
	}
	if len(b) > firmwareMaxBody {
		return "", fmt.Errorf("the answer is longer than %d bytes", firmwareMaxBody)
	}
	return parseRouterOS(b)
}

var firmwareMu sync.Mutex // one look-up at a time

// CheckFirmware looks up the newest firmware when that is switched on and
// due.
func (s *Server) CheckFirmware(ctx context.Context) {
	firmwareMu.Lock()
	defer firmwareMu.Unlock()
	if !s.firmwareSettings(ctx).Enabled {
		return
	}
	c, now := s.lastFirmwareCheck(ctx), s.now()
	wait := firmwareEvery
	if c.Err != "" || c.Checked.IsZero() {
		wait = firmwareRetry
	}
	if !c.Tried.IsZero() && !now.Before(c.Tried) && now.Before(c.Tried.Add(wait)) {
		return
	}
	// noted before asking, so a crash or a full database never makes it
	// ask again and again
	c.Tried = now
	if err := s.store.SetSetting(ctx, settingFirmwareCheck, c); err != nil {
		s.log.Warn("firmware look-up", "err", err)
		return
	}
	v, err := s.fetchRouterOS(ctx)
	if err != nil {
		c.Err = err.Error()
		s.log.Warn("the newest RouterOS version could not be looked up", "err", err)
	} else {
		c.Version, c.Checked, c.Err = v, now, ""
	}
	if err := s.store.SetSetting(ctx, settingFirmwareCheck, c); err != nil {
		s.log.Warn("firmware look-up", "err", err)
	}
}

// RunFirmwareCheck looks regularly whether a look-up is due.
func (s *Server) RunFirmwareCheck(ctx context.Context) {
	t := time.NewTicker(30 * time.Minute)
	defer t.Stop()
	for {
		s.CheckFirmware(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// newestFirmware is what a look-up found, nil while it is off or unknown.
func (s *Server) newestFirmware(ctx context.Context) *firmwareCheck {
	if !s.firmwareSettings(ctx).Enabled {
		return nil
	}
	if c := s.lastFirmwareCheck(ctx); c.Version != "" {
		return &c
	}
	return nil
}

// appliesTo tells whether the found version is the newest one of a device:
// RouterOS 7 only (a RouterOS 6 device has channels of its own).
func (c *firmwareCheck) appliesTo(vendor, version string) bool {
	return c != nil && vendor == "MikroTik" && strings.HasPrefix(version, "7.")
}

func (s *Server) handleFirmwareSettings(w http.ResponseWriter, r *http.Request) {
	f := FirmwareSettings{Enabled: r.FormValue("enabled") == "1"}
	if err := s.store.SetSetting(r.Context(), settingFirmware, f); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "settings.firmware", "settings", "looking up the newest RouterOS version: %v", f.Enabled)
	if f.Enabled {
		s.wg.Add(1)
		go func() { defer s.wg.Done(); s.CheckFirmware(s.life) }()
	}
	s.redirect(w, r, "/settings/version#firmware", "Saved.")
}
