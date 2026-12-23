package web

import (
	"net/http"
	"time"

	"github.com/max-zit/watchzit/internal/store"
)

// GET /api/v1/zit/info: what answers here. Without a token only the product
// and the API version (an exact version would help attackers); with one also
// the version, what this build can do, the identity of the installation and
// the token itself.

const (
	apiProduct = "watchzit"
	apiVersion = 1
)

// apiFeatures lists what the API of this build has, so a client switches
// parts on by name instead of comparing versions.
var apiFeatures = []string{
	"token.roles",     // a token has its own role
	"trusted_clients", // trusted API clients (Settings → Sign-in and security)
	"idempotency",     // Idempotency-Key on every POST
	"problems.ack",
	"maintenance.create",
	"maintenance.end",
	"devices.pages",     // cursor and changed_since of GET /devices
	"devices.inventory", // vendor, model, serial number, supplies of printers
	"firmware.read",     // firmware version, newest one of MikroTik
	"config.changes",    // changes of saved configurations, secrets masked
	"port_forwards",     // destination NAT rules of the newest saved configuration
	"connect",           // the one-click connection of FullZit
	FeatureOpsWrite,     // network actions (off until an administrator allows them)
}

type apiTokenJSON struct {
	Name      string     `json:"name"`
	Role      string     `json:"role"` // the effective one
	ExpiresAt *time.Time `json:"expires_at"`
}

type apiInfoJSON struct {
	Product    string        `json:"product"`
	APIVersion int           `json:"api_version"`
	Version    string        `json:"version,omitempty"`
	Features   []string      `json:"features,omitempty"`
	InstanceID string        `json:"instance_id,omitempty"`
	Token      *apiTokenJSON `json:"token,omitempty"`
}

// apiInfo answers requests without an Authorization header itself; all
// others go through apiAuth, so a wrong token is refused and counted.
func (s *Server) apiInfo() http.Handler {
	full := s.apiAuth(store.RoleViewer, s.apiInfoFull)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.Header.Values("Authorization")) > 0 {
			full.ServeHTTP(w, r)
			return
		}
		if _, blocked := s.apiBlocked(w, r); blocked {
			return
		}
		writeJSON(w, http.StatusOK, apiInfoJSON{Product: apiProduct, APIVersion: apiVersion})
	})
}

func (s *Server) apiInfoFull(w http.ResponseWriter, r *http.Request) {
	id, err := s.store.InstanceID(r.Context())
	if err != nil {
		s.log.Error("API info", "err", err)
		apiError(w, http.StatusInternalServerError, "internal error")
		return
	}
	out := apiInfoJSON{Product: apiProduct, APIVersion: apiVersion, Version: s.Version, Features: apiFeatures, InstanceID: id}
	if t, ok := r.Context().Value(ctxAPIKey{}).(*store.APIToken); ok {
		out.Token = &apiTokenJSON{Name: t.Name, Role: userFrom(r).Role, ExpiresAt: t.ExpiresAt}
	}
	writeJSON(w, http.StatusOK, out)
}
