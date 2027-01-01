package web_test

import (
	"context"
	"strings"
	"testing"

	"github.com/max-zit/watchzit/internal/proto"
	"github.com/max-zit/watchzit/internal/store"
)

// A collector from before 1.16 gets neither a database check that asks for a
// trusted certificate (it would not look at it, and send the password) nor
// a UniFi check with sites; the checks say why. An updated one gets them.
func TestOldCollectorGetsNoCertCheck(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	url, _ := agentServer(t, e)
	h := newRawAgent(t, e, url)
	tcp := e.site(h)
	c, err := e.st.CheckByID(ctx, tcp)
	if err != nil {
		t.Fatal(err)
	}
	add := func(in store.CheckInput) int64 {
		t.Helper()
		in.IntervalS = 60
		id, err := e.st.CreateCheck(ctx, c.DeviceID, in)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	plain := add(store.CheckInput{Type: store.CheckMySQL, Params: store.CheckParams{User: "mon", Secret: "plainpw1"}})
	pg := add(store.CheckInput{Type: store.CheckPostgres, Params: store.CheckParams{User: "mon", Secret: "strictpw", TLS: true}})
	ap := add(store.CheckInput{Type: store.CheckWireless, Params: store.CheckParams{Vendor: "unifi", User: "mon", Secret: "sitepw22", Site: "x1ab2cd3"}})
	_, cfg := h.hello() // 1.13.0
	if !strings.Contains(cfg, "plainpw1") || strings.Contains(cfg, "strictpw") || strings.Contains(cfg, "sitepw22") {
		t.Fatalf("an old collector got: %s", cfg)
	}
	for id, want := range map[int64]string{pg: store.StatusDown, ap: store.StatusDown, plain: store.StatusUnknown} {
		if c, _ := e.st.CheckByID(ctx, id); c.Status != want || want == store.StatusDown && !strings.Contains(c.LastText, "updated to 1.16") {
			t.Errorf("check %d is %s (%s)", id, c.Status, c.LastText)
		}
	}
	ws := h.dial()
	h.send(ws, proto.TypeHello, proto.Hello{Protocol: proto.Version, AgentVersion: "1.16.0"})
	b, err := readType(ws, proto.TypeCollectorConfig)
	if err != nil || !strings.Contains(string(b), "strictpw") || !strings.Contains(string(b), "sitepw22") {
		t.Fatalf("an updated collector got: %s %v", b, err)
	}
}
