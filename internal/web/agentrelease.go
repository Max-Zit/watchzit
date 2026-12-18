package web

import (
	"context"
	"crypto/sha256"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/max-zit/watchzit/internal/proto"
	"github.com/max-zit/watchzit/internal/update"
)

// Signed agent updates: every update an agent gets carries the signed
// manifest of the server's own release (manifest.json and its signature),
// and the agent installs only the agent that manifest lists for its
// system. The console looks for that manifest in its downloads folder
// (release-VERSION.json and .sig, which it keeps there, or manifest.json
// and manifest.json.sig copied there by hand), else at the update source,
// and keeps what it found. Without it (a development build, no access to
// the update source) agents are not updated and the Agents page says why.

// releaseProblem says why there is no signed release to send.
type releaseProblem int

const (
	releaseOK releaseProblem = iota
	releaseDevBuild
	releaseMissing
	releaseMismatch
)

type signedRelease struct {
	raw, sig []byte
	from     releaseFrom
	// rechecked: a saved release that did not fit, kept because the update
	// source could not be asked (it is not asked again for it)
	rechecked bool
}

// releaseFrom says where a release manifest was found.
type releaseFrom int

const (
	fromKept   releaseFrom = iota // release-VERSION.json the console saved
	fromCopied                    // manifest.json copied by hand
	fromSource                    // fetched from the update source just now
)

// agentReleases keeps the signed release per server version and downloads
// folder; load serializes the loading.
var agentReleases = struct {
	sync.Mutex
	load    sync.Mutex
	entries map[string]*releaseEntry
	// ignored: the SHA-256 of a copied manifest.json that did not match
	// the agent installers, per release key (it is not used again)
	ignored map[string][sha256.Size]byte
}{entries: map[string]*releaseEntry{}, ignored: map[string][sha256.Size]byte{}}

type releaseEntry struct {
	rel     *signedRelease
	problem releaseProblem
	tried   time.Time
	// mismatch: the platforms whose installer is not the one the release
	// lists (an update for them was refused)
	mismatch map[string]bool
}

// state is the problem the entry reports.
func (e *releaseEntry) state() releaseProblem {
	if e.rel != nil && len(e.mismatch) > 0 {
		return releaseMismatch
	}
	return e.problem
}

// releaseRetry is how long a failed look for the signed release is kept
// before the console asks the update source again.
const releaseRetry = 15 * time.Minute

func (s *Server) releaseKey() string { return s.Version + "|" + s.DownloadsDir }

// releaseFiles are the names the console keeps a release under.
func releaseFiles(dir, version string) (string, string) {
	p := filepath.Join(dir, "release-"+version+".json")
	return p, p + ".sig"
}

// cachedRelease is what the last look found, without looking again.
func (s *Server) cachedRelease() (*signedRelease, releaseProblem, bool) {
	agentReleases.Lock()
	defer agentReleases.Unlock()
	e := agentReleases.entries[s.releaseKey()]
	if e == nil {
		return nil, releaseOK, false
	}
	return e.rel, e.state(), true
}

// agentRelease returns the signed release of the server's version,
// looking for it when it was not found yet (at most every releaseRetry).
func (s *Server) agentRelease(ctx context.Context) (*signedRelease, releaseProblem) {
	if rel, p, ok := s.cachedRelease(); ok && (rel != nil || p == releaseDevBuild) {
		return rel, p
	}
	agentReleases.load.Lock()
	defer agentReleases.load.Unlock()
	key := s.releaseKey()
	agentReleases.Lock()
	e := agentReleases.entries[key]
	agentReleases.Unlock()
	if e != nil && (e.rel != nil || time.Since(e.tried) < releaseRetry) {
		return e.rel, e.problem
	}
	return s.loadRelease(ctx, key, true)
}

// loadRelease looks for the release (saved files only when saved) and
// keeps what it found; the caller holds agentReleases.load.
func (s *Server) loadRelease(ctx context.Context, key string, saved bool) (*signedRelease, releaseProblem) {
	rel, p := s.findRelease(ctx, saved)
	agentReleases.Lock()
	agentReleases.entries[key] = &releaseEntry{rel: rel, problem: p, tried: time.Now()}
	agentReleases.Unlock()
	return rel, p
}

// findRelease looks for the signed manifest of the server's version: in
// the downloads folder (when saved), else at the update source.
func (s *Server) findRelease(ctx context.Context, saved bool) (*signedRelease, releaseProblem) {
	if !proto.ValidVersion(s.Version) {
		return nil, releaseDevBuild
	}
	if s.DownloadsDir != "" && saved {
		kept, keptSig := releaseFiles(s.DownloadsDir, s.Version)
		agentReleases.Lock()
		ignored, hasIgnored := agentReleases.ignored[s.releaseKey()]
		agentReleases.Unlock()
		for _, f := range []struct {
			raw, sig string
			from     releaseFrom
		}{{kept, keptSig, fromKept}, {filepath.Join(s.DownloadsDir, "manifest.json"), filepath.Join(s.DownloadsDir, "manifest.json.sig"), fromCopied}} {
			raw, err1 := os.ReadFile(f.raw) // #nosec G304 -- fixed names in the downloads folder
			sig, err2 := os.ReadFile(f.sig) // #nosec G304 -- fixed names in the downloads folder
			if err1 != nil || err2 != nil {
				continue
			}
			if f.from == fromCopied && hasIgnored && sha256.Sum256(raw) == ignored {
				continue
			}
			if m, err := update.Verify(raw, sig, update.TrustedKeys); err == nil && m.Version == s.Version {
				return &signedRelease{raw: raw, sig: sig, from: f.from}, releaseOK
			}
		}
	}
	sources := []string{s.updateSource(ctx)}
	if os.Getenv("WATCHZIT_UPDATE_SOURCE") == "" && sources[0] != update.DefaultSource {
		// a testing channel holds only the newest candidate
		sources = append(sources, update.DefaultSource)
	}
	hc := &http.Client{Timeout: 20 * time.Second}
	for _, src := range sources {
		fctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		m, raw, sig, err := update.Fetch(fctx, hc, src, s.Version)
		cancel()
		if err != nil || m.Version != s.Version {
			continue
		}
		s.keepRelease(m.Version, raw, sig)
		return &signedRelease{raw: raw, sig: sig, from: fromSource}, releaseOK
	}
	return nil, releaseMissing
}

// keepRelease stores a verified release manifest in the downloads folder,
// for this version or the one an uploaded release installs next.
func (s *Server) keepRelease(version string, raw, sig []byte) {
	if s.DownloadsDir == "" || !proto.ValidVersion(version) {
		return
	}
	p, ps := releaseFiles(s.DownloadsDir, version)
	for _, f := range []struct {
		path string
		b    []byte
	}{{p, raw}, {ps, sig}} {
		tmp := f.path + ".tmp"
		if err := os.WriteFile(tmp, f.b, 0o600); err != nil {
			s.log.Warn("keeping the signed release", "err", err)
			return
		}
		if err := os.Rename(tmp, f.path); err != nil {
			_ = os.Remove(tmp)
			s.log.Warn("keeping the signed release", "err", err)
			return
		}
	}
}

// signAgentUpdate adds the signed release to an update, after checking
// that it lists exactly this installer for the agent's system (the agent
// checks the same). A saved manifest that does not list it may be a stale
// one: it is dropped (release-VERSION.json deleted, a copied manifest.json
// no longer used) and the update source asked again before the installers
// are reported as not those of the release.
func (s *Server) signAgentUpdate(ctx context.Context, u *proto.AgentUpdate, platform string) releaseProblem {
	rel, p := s.agentRelease(ctx)
	if rel == nil {
		return p
	}
	fits := func(rel *signedRelease) bool {
		_, err := update.CheckAgentUpdate(rel.raw, rel.sig, update.TrustedKeys, u.Version, platform, u.SHA256, u.Size)
		return err == nil
	}
	if !fits(rel) && rel.from != fromSource && !rel.rechecked {
		rel, p = s.reloadRelease(ctx, rel)
		if rel == nil {
			return p
		}
	}
	if !fits(rel) {
		s.setPlatformMismatch(platform, true)
		return releaseMismatch
	}
	s.setPlatformMismatch(platform, false)
	u.Manifest, u.ManifestSig, u.Results = rel.raw, string(rel.sig), true
	return releaseOK
}

// reloadRelease drops a saved release that did not fit and fetches it from
// the update source again (unless another update did that already).
func (s *Server) reloadRelease(ctx context.Context, stale *signedRelease) (*signedRelease, releaseProblem) {
	agentReleases.load.Lock()
	defer agentReleases.load.Unlock()
	key := s.releaseKey()
	agentReleases.Lock()
	e := agentReleases.entries[key]
	if e != nil && e.rel != stale {
		agentReleases.Unlock()
		return e.rel, e.state() // reloaded meanwhile
	}
	if stale.from == fromCopied {
		agentReleases.ignored[key] = sha256.Sum256(stale.raw)
	}
	delete(agentReleases.entries, key)
	agentReleases.Unlock()
	if stale.from == fromKept && s.DownloadsDir != "" {
		p, ps := releaseFiles(s.DownloadsDir, s.Version)
		for _, f := range []string{p, ps} {
			if err := os.Remove(f); err != nil && !os.IsNotExist(err) {
				s.log.Warn("removing a saved release that does not fit the agent installers", "err", err)
			}
		}
	}
	s.log.Warn("the saved release manifest does not fit the agent installers; asking the update source again", "version", s.Version)
	if rel, p := s.loadRelease(ctx, key, false); rel != nil || p == releaseDevBuild {
		return rel, p
	}
	// the update source cannot be asked: go on with the saved release for
	// the systems it fits (this one is reported as not fitting)
	kept := &signedRelease{raw: stale.raw, sig: stale.sig, from: stale.from, rechecked: true}
	agentReleases.Lock()
	agentReleases.entries[key] = &releaseEntry{rel: kept, tried: time.Now()}
	agentReleases.Unlock()
	return kept, releaseOK
}

// setPlatformMismatch records whether the installer for a platform is the
// one the release lists (the release itself stays).
func (s *Server) setPlatformMismatch(platform string, bad bool) {
	agentReleases.Lock()
	defer agentReleases.Unlock()
	e := agentReleases.entries[s.releaseKey()]
	if e == nil {
		return
	}
	if !bad {
		delete(e.mismatch, platform)
		return
	}
	if e.mismatch == nil {
		e.mismatch = map[string]bool{}
	}
	e.mismatch[platform] = true
}

// releaseProblemText says why agents are not updated ("" when they are).
func releaseProblemText(lang, version string, p releaseProblem) string {
	switch p {
	case releaseDevBuild:
		return translate(lang, "This console is a development build without a signed release: agents are not updated from it.")
	case releaseMissing:
		return translate(lang, "The signed release of version %s could not be loaded (no access to the update source?), so agents are not updated. Without internet access copy manifest.json and manifest.json.sig of that release into the downloads folder of the data directory.", version)
	case releaseMismatch:
		return translate(lang, "The agent installers on this server are not those of the signed release %s, so agents are not updated. Install the server package of that release again.", version)
	}
	return ""
}

// agentUpdateFailures keeps the last failed update an agent reported, per
// device (cleared when the agent connects with the server's version).
var agentUpdateFailures = struct {
	sync.Mutex
	m map[int64]updateFailure
}{m: map[int64]updateFailure{}}

type updateFailure struct {
	text    string    // shown on the Agents page
	key     string    // version and text: a change is audited at once
	audited time.Time // when it was last written to the audit log
}

// maxUpdateFailures bounds the map (one entry per agent device).
const maxUpdateFailures = 10000

// updateFailureAuditEvery: the same failure of a device is written to the
// audit log at most this often.
const updateFailureAuditEvery = time.Hour

// clipRunes cuts s to at most n runes (adding "…" when cut), as valid UTF-8.
func clipRunes(s string, n int) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n]) + "…"
}

// agentUpdateFailed records an update the agent refused or could not
// install, for the Agents page and the audit log (a repeated failure at
// most once an hour per device).
func (s *Server) agentUpdateFailed(ctx context.Context, c *agentConn, r proto.AgentUpdateResult) {
	version := r.Version
	if len(version) > 32 || !proto.ValidVersion(version) {
		version = "?"
	}
	msg := clipRunes(r.Error, 300)
	text := version + ": " + msg
	now := time.Now()
	agentUpdateFailures.Lock()
	prev, had := agentUpdateFailures.m[c.deviceID]
	audit := !had || prev.key != text || now.Sub(prev.audited) >= updateFailureAuditEvery
	if !had && len(agentUpdateFailures.m) >= maxUpdateFailures {
		// full: forget the failure audited longest ago
		var oldest int64
		first := true
		for id, f := range agentUpdateFailures.m {
			if first || f.audited.Before(agentUpdateFailures.m[oldest].audited) {
				oldest, first = id, false
			}
		}
		delete(agentUpdateFailures.m, oldest)
	}
	f := updateFailure{text: msg, key: text, audited: prev.audited}
	if audit {
		f.audited = now
	}
	agentUpdateFailures.m[c.deviceID] = f
	agentUpdateFailures.Unlock()
	if !audit {
		return
	}
	_ = s.store.Audit(ctx, "system", "", "agent.update.failed", "device:"+strconv.FormatInt(c.deviceID, 10), "agent did not install "+version+": "+msg)
	s.log.Warn("agent update failed", "device", c.deviceID, "version", version, "err", msg)
}

func clearAgentUpdateFailure(deviceID int64) {
	agentUpdateFailures.Lock()
	delete(agentUpdateFailures.m, deviceID)
	agentUpdateFailures.Unlock()
}

func agentUpdateFailuresCopy() map[int64]string {
	agentUpdateFailures.Lock()
	defer agentUpdateFailures.Unlock()
	out := make(map[int64]string, len(agentUpdateFailures.m))
	for k, v := range agentUpdateFailures.m {
		out[k] = v.text
	}
	return out
}
