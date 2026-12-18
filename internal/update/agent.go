package update

import (
	"errors"
	"fmt"
	"strings"
)

// Agent updates. The console sends an agent the signed manifest of the
// release with the update; the agent installs only the file that manifest
// lists for its own system, so a console that was taken over cannot make
// every agent run a program of its choice.

// AgentPlatform names the agent installer of a system in a release:
// "windows" (the MSI), "linux-amd64" or "linux-arm64".
func AgentPlatform(goos, goarch string) string {
	if goos == "windows" {
		return "windows"
	}
	return goos + "-" + goarch
}

// AgentFileName is the name of the agent for a platform in the release
// of a version (as tools/release/build.sh names it).
func AgentFileName(version, platform string) string {
	if platform == "windows" {
		return "watchzit-agent-" + version + "-x64.msi"
	}
	return "watchzit-agent-" + version + "-" + platform
}

// ErrUnsigned is an agent update without a signed release manifest.
var ErrUnsigned = errors.New("the update is not signed: the console sent no signed release manifest, so it was refused")

// CheckAgentUpdate verifies an agent update: the manifest must carry a
// signature of one of keys, be the release of version, and list the
// agent of platform with exactly this SHA-256 and size.
func CheckAgentUpdate(raw, sig []byte, keys []string, version, platform, sha256 string, size int64) (*File, error) {
	if len(raw) == 0 || len(sig) == 0 {
		return nil, ErrUnsigned
	}
	m, err := Verify(raw, sig, keys)
	if err != nil {
		return nil, fmt.Errorf("the update was refused: %w", err)
	}
	if m.Version != version {
		return nil, fmt.Errorf("the update was refused: the signed release is %s, not %s", m.Version, version)
	}
	name := AgentFileName(version, platform)
	for i := range m.Files {
		f := &m.Files[i]
		if f.Name != name || f.Kind != "agent" {
			continue
		}
		if !strings.EqualFold(f.SHA256, sha256) || f.Size != size {
			return nil, fmt.Errorf("the update was refused: the agent does not match %s of the signed release %s", name, version)
		}
		return f, nil
	}
	return nil, fmt.Errorf("the update was refused: the signed release %s has no %s", version, name)
}
