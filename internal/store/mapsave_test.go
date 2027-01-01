package store_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/max-zit/watchzit/internal/store"
)

type mapEnv struct {
	*testing.T
	st   *store.Store
	id   int64
	devs []int64
}

// newMapEnv is a map with the devices 0 to 2, joined 0–1 and 1–2, of which
// 0 and 1 are a HA group; device 3 is not on it.
func newMapEnv(t *testing.T) (*mapEnv, *store.MapLayout) {
	m := &mapEnv{T: t, st: open(t)}
	ctx := context.Background()
	for _, n := range []string{"a", "b", "c", "d"} {
		id, err := m.st.CreateDevice(ctx, store.DeviceInput{Name: n, Address: "10.0.0.1"})
		m.must(err)
		m.devs = append(m.devs, id)
	}
	var err error
	m.id, err = m.st.CreateMap(ctx, "Net", "")
	m.must(err)
	return m, m.save(&store.MapLayout{
		Nodes: []store.MapNode{m.node(-1, 0), m.node(-2, 1), m.node(-3, 2)},
		Links: []store.MapLink{{ID: -4, A: -1, B: -2}, {ID: -5, A: -2, B: -3}},
		HA:    []store.MapHA{{ID: -1, Name: "pair", Kind: "firewall", Nodes: []int64{-1, -2}}}})
}

func (m *mapEnv) must(err error) {
	m.Helper()
	if err != nil {
		m.Fatal(err)
	}
}

func (m *mapEnv) node(id int64, dev int) store.MapNode {
	return store.MapNode{ID: id, Kind: store.NodeDevice, DeviceID: m.devs[dev]}
}

func (m *mapEnv) save(l *store.MapLayout) *store.MapLayout {
	m.Helper()
	out, err := m.st.SaveMapLayout(context.Background(), m.id, l)
	m.must(err)
	return out
}

func (m *mapEnv) load() *store.MapLayout {
	m.Helper()
	l, err := m.st.MapLayout(context.Background(), m.id)
	m.must(err)
	return l
}

func idsOf(l *store.MapLayout) (nodes, links, ha []int64) {
	for _, n := range l.Nodes {
		nodes = append(nodes, n.ID)
	}
	for _, k := range l.Links {
		links = append(links, k.ID)
	}
	for _, g := range l.HA {
		ha = append(ha, g.ID)
	}
	return
}

// TestMapKeepsIDs: what a save does not remove keeps its id, with what was
// changed about it; an id of another map is not touched.
func TestMapKeepsIDs(t *testing.T) {
	m, first := newMapEnv(t)
	n1, k1, h1 := idsOf(first)
	l := m.load()
	l.HA[0].Name, l.Links[1].Label = "edge", "uplink"
	l.Links = append(l.Links, store.MapLink{ID: -1, A: n1[0], B: n1[2]})
	m.save(l)
	l = m.load()
	n2, k2, h2 := idsOf(l)
	if !slices.Equal(n1, n2) || len(k2) != 3 || !slices.Equal(k1, k2[:2]) || !slices.Equal(h1, h2) {
		t.Fatalf("ids before %v %v %v, after %v %v %v", n1, k1, h1, n2, k2, h2)
	}
	if l.HA[0].Name != "edge" || l.Links[1].Label != "uplink" {
		t.Fatalf("not changed: %+v %+v", l.HA, l.Links)
	}
	// sent to another map, and each twice
	ctx := context.Background()
	other, err := m.st.CreateMap(ctx, "Other", "")
	m.must(err)
	x := m.load()
	x.Rev = nil
	x.Links = append(x.Links, x.Links[0])
	out, err := m.st.SaveMapLayout(ctx, other, x)
	m.must(err)
	n3, k3, h3 := idsOf(out)
	for _, id := range append(append(n3, k3...), h3...) {
		if slices.Contains(n1, id) && slices.Contains(n3, id) || slices.Contains(k2, id) && slices.Contains(k3, id) || slices.Contains(h1, id) && slices.Contains(h3, id) {
			t.Fatalf("an id of the first map: %v %v %v", n3, k3, h3)
		}
	}
	if k := m.load().Links; len(k) != 3 {
		t.Fatalf("the first map has %d links", len(k))
	}
	// a group and a link that are left out go
	l = m.load()
	l.HA, l.Links = nil, l.Links[1:]
	m.save(l)
	if l = m.load(); len(l.HA) != 0 || len(l.Links) != 2 {
		t.Fatalf("left: %+v %+v", l.HA, l.Links)
	}
}

// TestMapDeviceAgain: a device that was removed from the map and added again
// can be saved, also when other nodes take over devices in the same save.
func TestMapDeviceAgain(t *testing.T) {
	m, l := newMapEnv(t)
	n := l.Nodes
	m.save(&store.MapLayout{Nodes: []store.MapNode{m.node(-1, 0), n[1], n[2]}})
	n = m.load().Nodes
	slices.SortFunc(n, func(a, b store.MapNode) int { return int(a.DeviceID - b.DeviceID) })
	m.save(&store.MapLayout{Nodes: []store.MapNode{{ID: n[0].ID, Kind: store.NodeDevice, DeviceID: n[1].DeviceID},
		{ID: n[1].ID, Kind: store.NodeDevice, DeviceID: n[0].DeviceID}, {ID: n[2].ID, Kind: store.NodeItem, Label: "x"}, m.node(-1, 2)}})
	if got := m.load().Nodes; len(got) != 4 {
		t.Fatalf("%+v", got)
	}
}

// TestMapSavedByTwo: a save made from an older state is refused and says
// which one is there now; with that one it is taken, also when what it holds
// was deleted meanwhile. What the map adds by itself is no such state.
func TestMapSavedByTwo(t *testing.T) {
	m, _ := newMapEnv(t)
	ctx := context.Background()
	rack := m.load()
	rack.Nodes = append(rack.Nodes, store.MapNode{ID: -1, Kind: store.NodeRack, U: 10})
	for i := range rack.Nodes[:2] {
		rack.Nodes[i].Parent, rack.Nodes[i].U = -1, i+1
	}
	m.save(rack)
	mine, theirs, auto := m.load(), m.load(), m.load()

	// by itself first: nobody is told
	auto.Nodes = append(auto.Nodes, m.node(-1, 3))
	_, err := m.st.SaveAutoMap(ctx, m.id, auto)
	m.must(err)

	// the other person takes the rack, the group and a link away
	for i := range theirs.Nodes {
		theirs.Nodes[i].Parent, theirs.Nodes[i].U = 0, 0
	}
	theirs.Nodes, theirs.HA, theirs.Links = theirs.Nodes[:3], nil, theirs.Links[1:]
	m.save(theirs)

	out, err := m.st.SaveMapLayout(ctx, m.id, mine)
	if !errors.Is(err, store.ErrMapChanged) || out == nil || *out.Rev == *mine.Rev {
		t.Fatalf("saved over the other's work: %v", err)
	}
	if l := m.load(); len(l.Nodes) != 3 || len(l.HA) != 0 {
		t.Fatalf("the refused save changed %+v", l)
	}
	if _, err := m.st.SaveAutoMap(ctx, m.id, auto); !errors.Is(err, store.ErrMapChanged) {
		t.Fatalf("the map's own addition overwrote a person: %v", err)
	}
	mine.Rev = out.Rev
	m.save(mine)
	l := m.load()
	if len(l.Nodes) != 4 || l.Nodes[0].Parent != l.Nodes[3].ID || len(l.Links) != 2 || len(l.HA) != 1 || len(l.HA[0].Nodes) != 2 {
		t.Fatalf("mine: %+v", l)
	}
	// an editor that does not know the state saves as ever
	l.Rev = nil
	m.save(l)
}

// TestMapGroupMemberDeleted: a map whose HA group lost a deleted device can
// still be saved.
func TestMapGroupMemberDeleted(t *testing.T) {
	m, l := newMapEnv(t)
	ctx := context.Background()
	_, err := m.st.DeleteDevice(ctx, m.devs[0])
	m.must(err)
	group := l.HA[0].ID
	l = m.load()
	if len(l.HA) != 1 || l.HA[0].ID != group || len(l.HA[0].Nodes) != 1 {
		t.Fatalf("groups %+v", l.HA)
	}
	l = m.save(l)
	l.Nodes = append(l.Nodes, m.node(-1, 3))
	l.HA[0].Nodes = append(l.HA[0].Nodes, -1)
	m.save(l)
	if l = m.load(); l.HA[0].ID != group || len(l.HA[0].Nodes) != 2 {
		t.Fatalf("groups %+v", l.HA)
	}
	_, err = m.st.DeleteDevice(ctx, m.devs[1])
	m.must(err)
	_, err = m.st.DeleteDevice(ctx, m.devs[3])
	m.must(err)
	m.save(m.load())
}
