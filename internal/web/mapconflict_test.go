package web_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/max-zit/watchzit/internal/store"
)

type mapAnswer struct {
	Rev    int64            `json:"rev"`
	Error  string           `json:"error"`
	Layout *store.MapLayout `json:"layout"`
}

func answer(t *testing.T, body string) (a mapAnswer) {
	t.Helper()
	if err := json.Unmarshal([]byte(body), &a); err != nil {
		t.Fatal(err, body)
	}
	return a
}

// TestMapSaveConflict: the second of two people who edit a map is asked; an
// editor of an older version, which sends back what it got, goes on saving.
func TestMapSaveConflict(t *testing.T) {
	e := newEnv(t)
	c, _ := e.setupAdmin("192.168.1.10")
	c.post("/maps", "name", "Net")
	load := func() mapAnswer { t.Helper(); return answer(t, c.get("/maps/1/layout").body) }
	save := func(l store.MapLayout, rev *int64) resp {
		t.Helper()
		l.Rev = rev
		return c.postJSON("/maps/1/layout", l)
	}
	page := load()
	if page.Layout.Rev != nil || strings.Contains(c.get("/maps/1/layout").body, `"layout":{"nodes":[],"links":[],"rev"`) {
		t.Fatal("an older editor would send the state back and be refused at its second save")
	}
	label := func(s string) store.MapLayout {
		return store.MapLayout{Nodes: []store.MapNode{{ID: -1, Kind: "label", Label: s}}}
	}
	first := save(label("first"), &page.Rev)
	if first.code != http.StatusOK || answer(t, first.body).Rev == page.Rev {
		t.Fatalf("first: %d %s", first.code, first.body)
	}
	second := save(label("second"), &page.Rev)
	a := answer(t, second.body)
	if second.code != http.StatusConflict || a.Rev != load().Rev || !strings.Contains(a.Error, "somebody else saved") {
		t.Fatalf("second: %d %s", second.code, second.body)
	}
	if l := load().Layout; len(l.Nodes) != 1 || l.Nodes[0].Label != "first" {
		t.Fatalf("overwritten: %+v", l)
	}
	if r := save(label("second"), &a.Rev); r.code != http.StatusOK {
		t.Fatalf("anyway: %d %s", r.code, r.body)
	}
	for _, s := range []string{"older editor", "older editor again"} {
		if r := save(label(s), nil); r.code != http.StatusOK {
			t.Fatalf("%s: %d %s", s, r.code, r.body)
		}
	}
	if l := load().Layout; len(l.Nodes) != 1 || l.Nodes[0].Label != "older editor again" {
		t.Fatalf("%+v", l)
	}
}
