package web

import (
	"context"
	"encoding/base64"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/max-zit/watchzit/internal/store"
)

// What devices are, for systems that keep a copy: the paged device list
// (?cursor= or ?changed_since=) and the inventory in both device answers.
// Without these parameters GET /api/v1/devices answers as it always did.

// apiFirmwareJSON: latest is null while it is not known (see firmware.go).
type apiFirmwareJSON struct {
	Version         string     `json:"version"`
	Latest          *string    `json:"latest"`
	LatestCheckedAt *time.Time `json:"latest_checked_at"`
	Source          *string    `json:"source"` // where latest comes from
}

type apiUnitJSON struct {
	Model    string `json:"model"`
	Serial   string `json:"serial"`
	Firmware string `json:"firmware"`
}

type apiSupplyJSON struct {
	Name      string     `json:"name"`
	LevelPct  *int       `json:"level_pct"`
	Text      string     `json:"text"`
	CheckedAt *time.Time `json:"checked_at"`
}

// apiInventoryJSON is a part of the device answers.
type apiInventoryJSON struct {
	Vendor      string           `json:"vendor"`
	Model       string           `json:"model"`
	Serial      string           `json:"serial"`
	Firmware    *apiFirmwareJSON `json:"firmware"`
	Units       []apiUnitJSON    `json:"units,omitempty"`
	Supplies    []apiSupplyJSON  `json:"supplies,omitempty"`
	InventoryAt *time.Time       `json:"inventory_at"`
	ChangedAt   time.Time        `json:"changed_at"`
}

// apiInventories loads the inventory part of device answers by device.
func (s *Server) apiInventories(ctx context.Context, ids ...int64) (map[int64]apiInventoryJSON, error) {
	inv, err := s.store.Inventories(ctx, ids)
	if err != nil {
		return nil, err
	}
	newest := s.newestFirmware(ctx)
	out := make(map[int64]apiInventoryJSON, len(inv))
	for id, x := range inv {
		j := toAPIInventory(x)
		if j.Firmware != nil && newest.appliesTo(x.Vendor, x.Firmware) {
			src := firmwareSource
			j.Firmware.Latest, j.Firmware.LatestCheckedAt, j.Firmware.Source = &newest.Version, &newest.Checked, &src
		}
		out[id] = j
	}
	return out, nil
}

func toAPIInventory(x *store.Inventory) apiInventoryJSON {
	out := apiInventoryJSON{Vendor: x.Vendor, Model: x.Model, Serial: x.Serial, InventoryAt: x.Read, ChangedAt: x.Changed}
	if x.Firmware != "" {
		out.Firmware = &apiFirmwareJSON{Version: x.Firmware}
	}
	for _, u := range x.Units {
		out.Units = append(out.Units, apiUnitJSON(u))
	}
	for _, y := range x.Supplies {
		out.Supplies = append(out.Supplies, apiSupplyJSON{Name: y.Name, LevelPct: y.Level, Text: y.Text, CheckedAt: y.Checked})
	}
	return out
}

type apiDevicePageItem struct {
	apiDeviceJSON
	apiInventoryJSON
}

type apiDevicePageJSON struct {
	Devices    []apiDevicePageItem `json:"devices"`
	NextCursor *string             `json:"next_cursor"`
	AsOf       time.Time           `json:"as_of"`
}

const (
	apiPageDefault = 200
	apiPageMax     = 500
	// apiSyncOverlap is taken off as_of, so a change that was being saved
	// while the list was read is found by the next changed_since.
	apiSyncOverlap = time.Minute
)

// A cursor holds the id of the last device sent and the start of the
// listing, so every page names the same as_of.
func deviceCursor(last int64, asOf time.Time) string {
	return base64.RawURLEncoding.EncodeToString([]byte("1:" + strconv.FormatInt(last, 10) + ":" + strconv.FormatInt(asOf.UnixMicro(), 10)))
}

func parseDeviceCursor(s string) (last int64, asOf time.Time, ok bool) {
	if len(s) > 100 {
		return 0, asOf, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return 0, asOf, false
	}
	p := strings.Split(string(raw), ":")
	if len(p) != 3 || p[0] != "1" {
		return 0, asOf, false
	}
	last, err1 := strconv.ParseInt(p[1], 10, 64)
	us, err2 := strconv.ParseInt(p[2], 10, 64)
	if err1 != nil || err2 != nil || last < 0 || us < 0 || us > 253402300799e6 { // year 9999
		return 0, asOf, false
	}
	return last, time.UnixMicro(us).UTC(), true
}

// wantsDevicePage tells whether the client asked for the paged list.
func wantsDevicePage(r *http.Request) bool {
	q := r.URL.Query()
	return q.Has("cursor") || q.Has("changed_since")
}

func (s *Server) apiDevicePage(w http.ResponseWriter, r *http.Request, f store.DeviceFilter) {
	ctx, q := r.Context(), r.URL.Query()
	limit := apiPageDefault
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > apiPageMax {
			apiError(w, http.StatusBadRequest, "limit must be 1–"+strconv.Itoa(apiPageMax))
			return
		}
		limit = n
	}
	var since *time.Time
	if v := q.Get("changed_since"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			apiError(w, http.StatusBadRequest, "changed_since must be a time as in RFC 3339, e.g. 2026-11-01T22:00:00Z")
			return
		}
		since = &t
	}
	var after int64
	var asOf time.Time
	var err error
	if v := q.Get("cursor"); v != "" {
		var ok bool
		if after, asOf, ok = parseDeviceCursor(v); !ok {
			apiError(w, http.StatusBadRequest, "the cursor is not one this API gave")
			return
		}
	} else {
		if asOf, err = s.store.DBTime(ctx); err != nil {
			s.apiFail(w, err)
			return
		}
		asOf = asOf.Add(-apiSyncOverlap).UTC().Truncate(time.Microsecond)
	}
	ds, more, err := s.store.DevicesPage(ctx, f, after, since, limit)
	if err != nil {
		s.apiFail(w, err)
		return
	}
	ids := make([]int64, len(ds))
	for i, d := range ds {
		ids[i] = d.ID
	}
	inv, err := s.apiInventories(ctx, ids...)
	if err != nil {
		s.apiFail(w, err)
		return
	}
	out := apiDevicePageJSON{Devices: []apiDevicePageItem{}, AsOf: asOf}
	for _, d := range ds {
		if x, ok := inv[d.ID]; ok {
			out.Devices = append(out.Devices, apiDevicePageItem{toAPIDevice(d), x})
		}
	}
	if more {
		c := deviceCursor(slices.Max(ids), asOf)
		out.NextCursor = &c
	}
	writeJSON(w, http.StatusOK, out)
}

// apiFail answers a failure on the server's side.
func (s *Server) apiFail(w http.ResponseWriter, err error) {
	if unstorable(err) {
		apiError(w, http.StatusBadRequest, msgUnstorable)
		return
	}
	s.log.Error("API", "err", err)
	apiError(w, http.StatusInternalServerError, "internal error")
}
