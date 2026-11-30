package web

import (
	"context"
	"errors"
	"io"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/max-zit/watchzit/internal/capture"
	"github.com/max-zit/watchzit/internal/store"
)

// Topology from a network capture: an administrator uploads a pcap or
// pcapng file; the parser reads it as it arrives (the file is never
// written to disk or kept) and what it shows is added to the findings:
// hosts with addresses and names, the switch the capture was taken on,
// spanning tree roots, the gateway. Hosts can then be added as devices
// and put on a map.

// MaxCapture is the largest capture accepted.
const MaxCapture = 200 << 20

type captureHost struct {
	capture.Host
	Kind     string // what LLDP / CDP say it is
	DeviceID int64  // already a device with one of its addresses
	Device   string
}

type captureData struct {
	Found      *store.Captured
	Hosts      []captureHost
	New        int // hosts that are not devices yet
	Maps       []*store.Map
	Groups     []store.Group
	MaxMB      int
	Neighbours []capture.Neighbour
}

func (s *Server) handleCapture(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	f, err := s.store.CaptureFindings(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	d := &captureData{Found: f, MaxMB: MaxCapture >> 20, Neighbours: f.Neighbours}
	byAddr, err := s.devicesByAddress(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	kinds := neighbourKinds(f.Neighbours)
	for _, h := range f.Hosts {
		ch := captureHost{Host: h, Kind: kinds[h.MAC]}
		for _, ip := range h.IPs {
			if dv := byAddr[ip]; dv != nil {
				ch.DeviceID, ch.Device = dv.ID, dv.Name
				break
			}
		}
		if ch.DeviceID == 0 && len(h.IPs) > 0 {
			d.New++
		}
		d.Hosts = append(d.Hosts, ch)
	}
	slices.SortStableFunc(d.Hosts, func(a, b captureHost) int {
		// hosts to add first, by address
		if (a.DeviceID == 0) != (b.DeviceID == 0) {
			if a.DeviceID == 0 {
				return -1
			}
			return 1
		}
		return 0
	})
	d.Maps, _ = s.store.Maps(ctx)
	d.Groups, _ = s.store.Groups(ctx)
	s.render(w, r, http.StatusOK, "capture", &Page{Title: "Topology from a capture", Nav: "devices", Data: d})
}

// devicesByAddress maps device addresses to devices.
func (s *Server) devicesByAddress(ctx context.Context) (map[string]*store.Device, error) {
	ds, err := s.store.Devices(ctx, store.DeviceFilter{})
	if err != nil {
		return nil, err
	}
	out := map[string]*store.Device{}
	for _, d := range ds {
		out[strings.ToLower(d.Address)] = d
	}
	return out, nil
}

// neighbourKinds says what the LLDP / CDP neighbours are, by MAC address.
func neighbourKinds(ns []capture.Neighbour) map[string]string {
	out := map[string]string{}
	for _, n := range ns {
		c := n.Caps
		switch {
		case strings.Contains(c, "access point"):
			out[n.MAC] = "accesspoint"
		case strings.Contains(c, "bridge") || strings.Contains(c, "switch"):
			out[n.MAC] = "switch" // also a layer 3 switch that routes
		case strings.Contains(c, "router"):
			out[n.MAC] = "router"
		}
	}
	return out
}

// handleCaptureUpload reads an uploaded capture as it arrives.
func (s *Server) handleCaptureUpload(w http.ResponseWriter, r *http.Request) {
	const back = "/discovery/capture"
	lang := s.lang(r, userFrom(r))
	// a large capture over a slow line takes longer than the usual request
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(20 * time.Minute))
	_ = rc.SetWriteDeadline(time.Now().Add(25 * time.Minute))
	r.Body = http.MaxBytesReader(w, r.Body, MaxCapture+1<<20)
	mr, err := r.MultipartReader()
	if err != nil {
		s.redirectErr(w, r, back, "Choose a capture file.")
		return
	}
	var found *capture.Finding
	var name string
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			s.redirectErr(w, r, back, captureErr(err))
			return
		}
		if part.FormName() != "file" || found != nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(part, 1<<16))
			continue
		}
		name = part.FileName()
		found, err = capture.Read(io.LimitReader(part, MaxCapture))
		if err != nil {
			s.redirectErr(w, r, back, captureErr(err))
			return
		}
		_, _ = io.Copy(io.Discard, part) // the rest past the limit, if any
	}
	if found == nil {
		s.redirectErr(w, r, back, "Choose a capture file.")
		return
	}
	if err := s.store.AddCapture(r.Context(), found); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "capture.import", "capture", "read the capture %q: %d packets, %d hosts, %d LLDP/CDP neighbours", truncateRunes(name, 100), found.Packets, len(found.Hosts), len(found.Neighbours))
	msg := translate(lang, "%d packets read: %d hosts, %d LLDP or CDP neighbours, %d spanning tree roots.", found.Packets, len(found.Hosts), len(found.Neighbours), len(found.Roots))
	if found.Truncated {
		msg += " " + translate(lang, "Only the first %d hosts were kept.", capture.MaxHosts)
	}
	s.redirect(w, r, back, msg)
}

func captureErr(err error) string {
	var mbe *http.MaxBytesError
	switch {
	case errors.As(err, &mbe):
		return "The capture is larger than 200 MB. Capture a shorter time or filter it (for example only ARP, LLDP, CDP, DHCP, mDNS and NetBIOS)."
	case errors.Is(err, capture.ErrFormat):
		return "The file is not a pcap or pcapng capture (save it in Wireshark as pcap or pcapng)."
	}
	return "The capture could not be read completely. Save it again in Wireshark as pcap or pcapng."
}

func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}

// handleCaptureAdd adds chosen hosts as devices and puts them on a map;
// do=clear forgets the findings.
func (s *Server) handleCaptureAdd(w http.ResponseWriter, r *http.Request) {
	const back = "/discovery/capture"
	ctx := r.Context()
	_ = r.ParseForm()
	lang := s.lang(r, userFrom(r))
	if r.FormValue("do") == "clear" {
		if err := s.store.ClearCaptures(ctx); err != nil {
			s.serverError(w, r, err)
			return
		}
		s.audit(r, "capture.clear", "capture", "cleared the findings of network captures")
		s.redirect(w, r, back, "Saved.")
		return
	}
	want := map[string]bool{}
	for _, m := range r.Form["mac"] {
		want[strings.ToLower(m)] = true
	}
	if len(want) == 0 {
		s.redirectErr(w, r, back, "Choose at least one host.")
		return
	}
	f, err := s.store.CaptureFindings(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	byAddr, err := s.devicesByAddress(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	group, _ := strconv.ParseInt(r.FormValue("group"), 10, 64)
	mapID, _ := strconv.ParseInt(r.FormValue("map"), 10, 64)
	kinds := neighbourKinds(f.Neighbours)
	var ids []int64
	var failed []string
	for _, h := range f.Hosts {
		if !want[h.MAC] || len(h.IPs) == 0 {
			continue
		}
		if dv := byAddr[h.IPs[0]]; dv != nil {
			ids = append(ids, dv.ID)
			continue
		}
		kind := kinds[h.MAC]
		if kind == "" {
			kind = "other"
		}
		in := store.DeviceInput{Name: h.Name, Address: h.IPs[0], Kind: kind, GroupID: group}
		if in.Name == "" {
			in.Name = h.IPs[0]
		}
		id, err := s.store.CreateDevice(ctx, in)
		if err == store.ErrConflict {
			in.Name += " (" + h.IPs[0] + ")"
			id, err = s.store.CreateDevice(ctx, in)
		}
		if err != nil {
			failed = append(failed, in.Name+": "+translate(lang, storeErr(err)))
			continue
		}
		_, _ = s.store.CreateCheck(ctx, id, store.CheckInput{Type: store.CheckICMP})
		_, _ = s.store.ApplyAutoTemplates(ctx, id, in.Kind)
		s.audit(r, "device.create", "device:"+strconv.FormatInt(id, 10), "added %s (%s) from a network capture", in.Name, in.Address)
		ids = append(ids, id)
	}
	placed := false
	if mapID > 0 && len(ids) > 0 {
		if placed, err = s.placeCaptured(ctx, mapID, ids, f.Neighbours); err != nil && !errors.Is(err, store.ErrNotFound) {
			s.serverError(w, r, err)
			return
		}
	}
	s.poller.Reload()
	if len(failed) > 0 {
		s.redirectErr(w, r, back, strings.Join(failed, "; "))
		return
	}
	msg := translate(lang, "%d devices added. Devices that answered SNMP can get more checks on their page (SNMP discovery).", len(ids))
	if placed {
		msg += " " + translate(lang, "They are on the map, next to the switch the capture was taken on when it is there.")
	}
	s.redirect(w, r, back, msg)
}

// placeCaptured puts devices on a map that are not on it: next to the
// switch the capture was taken on (an LLDP or CDP neighbour that is on the
// map), else next to the last node.
func (s *Server) placeCaptured(ctx context.Context, mapID int64, ids []int64, ns []capture.Neighbour) (bool, error) {
	l, err := s.store.MapLayout(ctx, mapID)
	if err != nil {
		return false, err
	}
	on := map[int64]bool{}
	for _, n := range l.Nodes {
		if n.Kind == store.NodeDevice {
			on[n.DeviceID] = true
		}
	}
	byAddr, err := s.devicesByAddress(ctx)
	if err != nil {
		return false, err
	}
	var near *store.MapNode
	for _, nb := range ns {
		if dv := byAddr[strings.ToLower(nb.Address)]; dv != nil && nb.Address != "" {
			for i := range l.Nodes {
				if n := &l.Nodes[i]; n.Kind == store.NodeDevice && n.DeviceID == dv.ID {
					near = n
					break
				}
			}
		}
		if near != nil {
			break
		}
	}
	if near == nil {
		near = &store.MapNode{X: 0, Y: 0}
		if len(l.Nodes) > 0 {
			near = &l.Nodes[len(l.Nodes)-1]
		}
	}
	next := int64(-1)
	added := 0
	for _, id := range ids {
		if on[id] {
			continue
		}
		x, y := freeSpotNear(l, near)
		l.Nodes = append(l.Nodes, store.MapNode{ID: next, Kind: store.NodeDevice, DeviceID: id, X: math.Round(x), Y: math.Round(y)})
		next--
		added++
	}
	if added == 0 {
		return false, nil
	}
	l.SeenLink, l.SeenNode = 0, 0
	_, err = s.store.SaveMapLayout(ctx, mapID, l)
	return err == nil, err
}
