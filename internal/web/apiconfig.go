package web

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/max-zit/watchzit/internal/cfgbackup"
	"github.com/max-zit/watchzit/internal/store"
)

// GET /api/v1/devices/{id}/config-changes: what changed in the saved
// configurations of a device. Secrets never leave: both versions are
// masked whole before they are compared (cfgbackup/mask.go); where that is
// not possible, and for viewers, only the numbers of lines are given.

const (
	configDiffMax     = 64 << 10 // bytes of one comparison
	configChangesDef  = 20
	configChangesMax  = 50
	configDiffContext = 3
	// configChangesTime ends a list early; the rest comes with the next
	// request (comparing two big configurations takes seconds)
	configChangesTime = 10 * time.Second
)

type apiConfigChangeJSON struct {
	ID            int64     `json:"id"`
	At            time.Time `json:"at"`
	LinesAdded    int       `json:"lines_added"`
	LinesRemoved  int       `json:"lines_removed"`
	Diff          *string   `json:"diff"`
	DiffTruncated bool      `json:"diff_truncated"`
	// SecretsChanged: some lines differ only in what was masked (null: not
	// compared)
	SecretsChanged *bool  `json:"secrets_changed"`
	Note           string `json:"note,omitempty"`
}

type apiConfigChangesJSON struct {
	Changes   []apiConfigChangeJSON `json:"changes"`
	NextAfter int64                 `json:"next_after"`
	More      bool                  `json:"more"`
}

// configDiffs lets one comparison run at a time: each may need 200 MB.
var configDiffs = make(chan struct{}, 1)

// configTurn waits until nobody compares; the caller calls done after it.
func configTurn(ctx context.Context) (done func(), err error) {
	select {
	case configDiffs <- struct{}{}:
		return func() { <-configDiffs }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (s *Server) apiConfigChanges(w http.ResponseWriter, r *http.Request) {
	ctx, q := r.Context(), r.URL.Query()
	id, ok := pathID(r, "id")
	if !ok {
		apiError(w, http.StatusNotFound, "no such device")
		return
	}
	if _, err := s.store.DeviceByID(ctx, id); err != nil {
		apiError(w, http.StatusNotFound, "no such device")
		return
	}
	var after int64
	limit := configChangesDef
	var err error
	if v := q.Get("after"); v != "" {
		if after, err = strconv.ParseInt(v, 10, 64); err != nil || after < 0 {
			apiError(w, http.StatusBadRequest, "after must be the id of a change")
			return
		}
	}
	if v := q.Get("limit"); v != "" {
		if limit, err = strconv.Atoi(v); err != nil || limit < 1 || limit > configChangesMax {
			apiError(w, http.StatusBadRequest, "limit must be 1–"+strconv.Itoa(configChangesMax))
			return
		}
	}
	vs, err := s.store.ConfigChanges(ctx, id, after, limit+1)
	if err != nil {
		s.apiFail(w, err)
		return
	}
	out := apiConfigChangesJSON{Changes: []apiConfigChangeJSON{}, NextAfter: after}
	if len(vs) > limit {
		vs, out.More = vs[:limit], true
	}
	canRead := store.RoleAtMost(store.RoleOperator, userFrom(r).Role)
	start := time.Now()
	var shown []string
	for i, v := range vs {
		if i > 0 && time.Since(start) > configChangesTime {
			out.More = true
			break
		}
		c := apiConfigChangeJSON{ID: v.ID, At: v.At, LinesAdded: v.Added, LinesRemoved: v.Removed}
		if !canRead {
			c.Note = "the changed lines need a token with the operator role"
		} else if err := s.configDiff(ctx, id, &c); err != nil {
			if ctx.Err() != nil {
				return // the client is gone
			}
			s.apiFail(w, err)
			return
		}
		if c.Diff != nil {
			shown = append(shown, strconv.FormatInt(v.ID, 10))
		}
		out.Changes, out.NextAfter = append(out.Changes, c), v.ID
	}
	if len(shown) > 0 {
		s.apiAudit(r, "backup.view", "device:"+strconv.FormatInt(id, 10), "changes of configuration versions %s read, secrets masked", strings.Join(shown, ", "))
	}
	writeJSON(w, http.StatusOK, out)
}

// configDiff adds the masked comparison of a version with the one before.
func (s *Server) configDiff(ctx context.Context, dev int64, c *apiConfigChangeJSON) error {
	done, err := configTurn(ctx)
	if err != nil {
		return err
	}
	defer done()
	cur, prev, err := s.store.ConfigVersionByID(ctx, dev, c.ID)
	if err != nil {
		if err == store.ErrNotFound { // its turn to be deleted came meanwhile
			c.Note = "the version is no longer kept"
			return nil
		}
		return err
	}
	if prev == nil {
		c.Note = "the version before is no longer kept, so there is nothing to compare with"
		return nil
	}
	lines, hidden, ok := cfgbackup.MaskedDiff(ctx, prev.Method, prev.Content, cur.Method, cur.Content)
	if err := ctx.Err(); err != nil {
		return err
	}
	if !ok {
		c.Note = "the form of this configuration is not known, so its secrets cannot be masked; only the numbers of lines are given"
		return nil
	}
	text, cut := cfgbackup.DiffText(cfgbackup.Context(lines, configDiffContext), configDiffMax)
	c.Diff, c.DiffTruncated, c.SecretsChanged = &text, cut, &hidden
	var notes []string
	if hidden {
		notes = append(notes, "some lines differ only in secrets, which are not shown")
	}
	if cut {
		notes = append(notes, "the comparison is longer than 64 KB and was cut after a whole line")
	}
	c.Note = strings.Join(notes, "; ")
	return nil
}

// ---- port forwards

type apiPortForwardJSON struct {
	ExternalIP        string `json:"external_ip"`
	ExternalInterface string `json:"external_interface"`
	ExternalPort      string `json:"external_port"`
	InternalIP        string `json:"internal_ip"`
	InternalPort      string `json:"internal_port"`
	Protocol          string `json:"protocol"`
	Enabled           bool   `json:"enabled"`
	Comment           string `json:"comment"`
}

type apiPortForwardsJSON struct {
	// Supported: there is a configuration of a kind whose rules can be read.
	// Without it an empty list says nothing about the device.
	Supported    bool                 `json:"supported"`
	ConfigAt     *time.Time           `json:"config_at"`
	PortForwards []apiPortForwardJSON `json:"port_forwards"`
}

// apiPortForwards reads the destination NAT rules from the newest saved
// configuration, at every request, so they follow each new backup.
func (s *Server) apiPortForwards(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		apiError(w, http.StatusNotFound, "no such device")
		return
	}
	if _, err := s.store.DeviceByID(r.Context(), id); err != nil {
		apiError(w, http.StatusNotFound, "no such device")
		return
	}
	v, err := s.store.LatestConfig(r.Context(), id)
	if err != nil {
		s.apiFail(w, err)
		return
	}
	out := apiPortForwardsJSON{PortForwards: []apiPortForwardJSON{}}
	if v != nil {
		out.ConfigAt = &v.At
		if m := cfgbackup.MaskMethod(v.Method, v.Content); m != "" {
			out.Supported = true
			for _, p := range cfgbackup.PortForwards(r.Context(), m, v.Content) {
				j := apiPortForwardJSON(p)
				j.ExternalInterface, j.Comment = store.DeviceText(j.ExternalInterface, 64), store.DeviceText(j.Comment, 100)
				out.PortForwards = append(out.PortForwards, j)
			}
		}
	}
	writeJSON(w, http.StatusOK, out)
}
