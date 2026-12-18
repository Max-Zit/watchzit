package web

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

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
}

// agentReleases keeps the signed release per server version and downloads
// folder; load serializes the loading.
var agentReleases = struct {
	sync.Mutex
	load    sync.Mutex
	entries map[string]*releaseEntry
}{entries: map[string]*releaseEntry{}}

type releaseEntry struct {
	rel     *signedRelease
	problem releaseProblem
	tried   time.Time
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
	return e.rel, e.problem, true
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
	rel, p := s.findRelease(ctx)
	agentReleases.Lock()
	agentReleases.entries[key] = &releaseEntry{rel: rel, problem: p, tried: time.Now()}
	agentReleases.Unlock()
	return rel, p
}

// findRelease looks for the signed manifest of the server's version.
func (s *Server) findRelease(ctx context.Context) (*signedRelease, releaseProblem) {
	if !proto.ValidVersion(s.Version) {
		return nil, releaseDevBuild
	}
	if s.DownloadsDir != "" {
		kept, keptSig := releaseFiles(s.DownloadsDir, s.Version)
		for _, f := range [][2]string{{kept, keptSig}, {filepath.Join(s.DownloadsDir, "manifest.json"), filepath.Join(s.DownloadsDir, "manifest.json.sig")}} {
			raw, err1 := os.ReadFile(f[0]) // #nosec G304 -- fixed names in the downloads folder
			sig, err2 := os.ReadFile(f[1]) // #nosec G304 -- fixed names in the downloads folder
			if err1 != nil || err2 != nil {
				continue
			}
			if m, err := update.Verify(raw, sig, update.TrustedKeys); err == nil && m.Version == s.Version {
				return &signedRelease{raw: raw, sig: sig}, releaseOK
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
		return &signedRelease{raw: raw, sig: sig}, releaseOK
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
// checks the same).
func (s *Server) signAgentUpdate(ctx context.Context, u *proto.AgentUpdate, platform string) releaseProblem {
	rel, p := s.agentRelease(ctx)
	if rel == nil {
		return p
	}
	if _, err := update.CheckAgentUpdate(rel.raw, rel.sig, update.TrustedKeys, u.Version, platform, u.SHA256, u.Size); err != nil {
		s.setReleaseProblem(releaseMismatch)
		return releaseMismatch
	}
	u.Manifest, u.ManifestSig, u.Results = rel.raw, string(rel.sig), true
	return releaseOK
}

// setReleaseProblem records a problem found when an update was sent (the
// release itself stays).
func (s *Server) setReleaseProblem(p releaseProblem) {
	agentReleases.Lock()
	defer agentReleases.Unlock()
	if e := agentReleases.entries[s.releaseKey()]; e != nil {
		e.problem = p
	}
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
	m map[int64]string
}{m: map[int64]string{}}

// agentUpdateFailed records an update the agent refused or could not
// install, for the Agents page and the audit log.
func (s *Server) agentUpdateFailed(ctx context.Context, c *agentConn, r proto.AgentUpdateResult) {
	msg := r.Error
	if len(msg) > 300 {
		msg = msg[:300] + "…"
	}
	agentUpdateFailures.Lock()
	agentUpdateFailures.m[c.deviceID] = msg
	agentUpdateFailures.Unlock()
	_ = s.store.Audit(ctx, "system", "", "agent.update.failed", "device:"+strconv.FormatInt(c.deviceID, 10), "agent did not install "+r.Version+": "+msg)
	s.log.Warn("agent update failed", "device", c.deviceID, "version", r.Version, "err", msg)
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
		out[k] = v
	}
	return out
}
