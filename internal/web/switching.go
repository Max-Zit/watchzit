package web

import (
	"context"
	"math"
	"net/http"
	"strconv"
	"strings"

	"github.com/max-zit/watchzit/internal/store"
)

// Access points of a wireless controller: add them as devices and put
// them on the maps that show the controller, under it; forget the ones
// that were taken away (otherwise they stay down).

func (s *Server) handleAPs(w http.ResponseWriter, r *http.Request) {
	dev := s.loadDevice(w, r)
	if dev == nil {
		return
	}
	ctx := r.Context()
	back := "/devices/" + strconv.FormatInt(dev.ID, 10) + "#aps"
	_ = r.ParseForm()
	want := map[string]bool{}
	for _, m := range r.Form["mac"] {
		want[strings.ToLower(m)] = true
	}
	if len(want) == 0 {
		s.redirectErr(w, r, back, "Choose at least one access point.")
		return
	}
	aps, err := s.store.WirelessAPs(ctx, dev.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	lang := s.lang(r, userFrom(r))
	switch r.FormValue("do") {
	case "forget":
		n := 0
		for _, a := range aps {
			if want[a.MAC] {
				if err := s.store.ForgetWirelessAP(ctx, dev.ID, a.MAC); err != nil {
					s.serverError(w, r, err)
					return
				}
				n++
			}
		}
		s.audit(r, "device.aps", "device:"+strconv.FormatInt(dev.ID, 10), "removed %d access points from the list of %s", n, dev.Name)
		s.redirect(w, r, back, "Saved.")
		return
	case "add":
	default:
		s.redirectErr(w, r, back, "Unknown action.")
		return
	}
	var ids []int64
	var failed []string
	group := int64(0)
	if dev.GroupID != nil {
		group = *dev.GroupID
	}
	for _, a := range aps {
		if !want[a.MAC] {
			continue
		}
		if a.DeviceID != 0 {
			ids = append(ids, a.DeviceID)
			continue
		}
		if a.Address == "" {
			failed = append(failed, a.Name+": "+translate(lang, "the controller does not report its address"))
			continue
		}
		in := store.DeviceInput{Name: a.Name, Address: a.Address, Kind: "accesspoint", GroupID: group, Parent: dev.ID}
		if in.Name == "" {
			in.Name = a.Address
		}
		id, err := s.store.CreateDevice(ctx, in)
		if err == store.ErrConflict {
			in.Name += " (" + a.Address + ")"
			id, err = s.store.CreateDevice(ctx, in)
		}
		if err != nil {
			failed = append(failed, a.Name+": "+translate(lang, storeErr(err)))
			continue
		}
		_, _ = s.store.CreateCheck(ctx, id, store.CheckInput{Type: store.CheckICMP})
		_, _ = s.store.ApplyAutoTemplates(ctx, id, in.Kind)
		_ = s.store.LinkWirelessAP(ctx, dev.ID, a.MAC, id)
		s.audit(r, "device.create", "device:"+strconv.FormatInt(id, 10), "added %s (%s), an access point of %s", in.Name, in.Address, dev.Name)
		ids = append(ids, id)
	}
	maps, err := s.placeUnder(ctx, dev.ID, ids)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.poller.Reload()
	if len(failed) > 0 {
		s.redirectErr(w, r, back, strings.Join(failed, "; "))
		return
	}
	s.redirect(w, r, back, translate(lang, "%d access points added; placed on %d maps.", len(ids), maps))
}

// placeUnder puts devices on every map that shows the controller, in a
// row under it, each with a wireless link to it; it returns the number of
// maps changed.
func (s *Server) placeUnder(ctx context.Context, controller int64, devs []int64) (int, error) {
	if len(devs) == 0 {
		return 0, nil
	}
	ms, err := s.store.Maps(ctx)
	if err != nil {
		return 0, err
	}
	changed := 0
	for _, m := range ms {
		var placed bool
		if err := mapAgain(func() error { placed, err = s.placeOn(ctx, m.ID, controller, devs); return err }); err != nil {
			return changed, err
		}
		if placed {
			changed++
		}
	}
	return changed, nil
}

// placeOn is placeUnder for one map; it reports whether it changed the map.
func (s *Server) placeOn(ctx context.Context, mapID, controller int64, devs []int64) (bool, error) {
	l, err := s.store.MapLayout(ctx, mapID)
	if err != nil {
		return false, err
	}
	var ctl *store.MapNode
	nodeOf := map[int64]int64{}
	for i := range l.Nodes {
		n := &l.Nodes[i]
		if n.Kind == store.NodeDevice {
			nodeOf[n.DeviceID] = n.ID
			if n.DeviceID == controller && ctl == nil {
				ctl = n
			}
		}
	}
	if ctl == nil {
		return false, nil
	}
	linked := func(a, b int64) bool {
		for _, k := range l.Links {
			if (k.A == a && k.B == b) || (k.A == b && k.B == a) {
				return true
			}
		}
		return false
	}
	next, added := int64(-1), 0
	var fresh []int64
	for _, d := range devs {
		if _, ok := nodeOf[d]; !ok {
			fresh = append(fresh, d)
		}
	}
	for i, d := range fresh {
		x := ctl.X + (float64(i)-float64(len(fresh)-1)/2)*130
		y := ctl.Y + 190
		if ctl.Parent != 0 || !spotFree(l, x, y) {
			x, y = freeSpotNear(l, ctl)
		}
		l.Nodes = append(l.Nodes, store.MapNode{ID: next, Kind: store.NodeDevice, DeviceID: d, X: math.Round(x), Y: math.Round(y)})
		nodeOf[d] = next
		next--
		added++
	}
	for _, d := range devs {
		if nid := nodeOf[d]; !linked(ctl.ID, nid) {
			l.Links = append(l.Links, store.MapLink{ID: next, A: ctl.ID, B: nid, Kind: "wireless", Route: "straight"})
			next--
			added++
		}
	}
	if added == 0 {
		return false, nil
	}
	l.SeenLink, l.SeenNode = 0, 0 // nothing was removed by hand
	_, err = s.store.SaveMapLayout(ctx, mapID, l)
	return err == nil, err
}

func spotFree(l *store.MapLayout, x, y float64) bool {
	for _, n := range l.Nodes {
		if math.Abs(n.X-x) < 110 && math.Abs(n.Y-y) < 110 {
			return false
		}
	}
	return true
}
