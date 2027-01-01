package web_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/max-zit/watchzit/internal/proto"
	"github.com/max-zit/watchzit/internal/store"
)

// An agent whose enrollment was stored, but never got the answer, asks
// again with the same key: it gets its device, also when the code is used
// up. A copy of the key of an agent that reports does not.
func TestEnrollAgainAfterLostAnswer(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	id, tok, err := e.st.CreateEnrollToken(ctx, "t", 0, 1, 1, "admin")
	if err != nil {
		t.Fatal(err)
	}
	pub, other := []byte("0123456789abcdef0123456789abcdef"), []byte("fedcba9876543210fedcba9876543210")
	enroll := func(tok string, key []byte) (*store.AgentInfo, error) {
		return e.st.EnrollAgent(ctx, tok, key, "pc", "Windows 11", "1.16.0", []string{"10.1.0.6"}, "10.1.0.6")
	}
	a, err := enroll(tok, pub)
	if err != nil {
		t.Fatal(err)
	}
	b, err := enroll(tok, pub)
	if err != nil || b.DeviceID != a.DeviceID || b.AgentID != a.AgentID || b.Device != a.Device {
		t.Fatalf("again: %+v %v", b, err)
	}
	if _, err := enroll(tok, other); !errors.Is(err, store.ErrTokenInvalid) {
		t.Fatalf("another computer with the used code: %v", err)
	}
	if _, err := enroll("wrong", pub); !errors.Is(err, store.ErrTokenInvalid) {
		t.Fatalf("without a code: %v", err)
	}
	var uses int
	if err := e.st.Pool().QueryRow(ctx, `SELECT uses FROM enroll_tokens WHERE id=$1`, id).Scan(&uses); err != nil || uses != 1 {
		t.Fatalf("uses %d %v", uses, err)
	}
	if err := e.st.SetAgentInventory(ctx, a.DeviceID, &proto.Inventory{Hostname: "pc"}); err != nil {
		t.Fatal(err)
	}
	if _, err := enroll(tok, pub); err == nil {
		t.Fatal("a copy of a working agent's key was enrolled")
	}
}

// A hello the database did not take ends the channel: the agent connects
// again instead of staying without its work.
func TestHelloNotStoredClosesChannel(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	url, _ := agentServer(t, e)
	h := newRawAgent(t, e, url)
	ws := h.dial()
	h.send(ws, proto.TypeHello, proto.Hello{Protocol: proto.Version, AgentVersion: "1.16.0"})
	h.send(ws, proto.TypeReport, proto.Report{})
	waitFor(t, "the agent check", func() bool {
		cs, _ := e.st.DeviceChecks(ctx, h.dev)
		return len(cs) > 0 && cs[0].Status == store.StatusUp
	})
	if _, err := e.st.Pool().Exec(ctx, `ALTER TABLE devices RENAME COLUMN agent_online TO away`); err != nil {
		t.Fatal(err)
	}
	// agentCols reads the column too: put it back under a generated name the
	// update cannot write
	if _, err := e.st.Pool().Exec(ctx, `ALTER TABLE devices ADD COLUMN agent_online boolean GENERATED ALWAYS AS (false) STORED`); err != nil {
		t.Fatal(err)
	}
	ws = h.dial()
	h.send(ws, proto.TypeHello, proto.Hello{Protocol: proto.Version, AgentVersion: "1.16.0", Hostname: "pc", OS: "Linux"})
	if _, err := readType(ws, proto.TypeWelcome); websocket.CloseStatus(err) != websocket.StatusTryAgainLater {
		t.Fatalf("after a hello that was not stored: %v", err)
	}
	// it connects again at once: no "agent offline" for that
	time.Sleep(300 * time.Millisecond)
	cs, err := e.st.DeviceChecks(ctx, h.dev)
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) == 0 {
		t.Fatal("no check")
	}
	for _, c := range cs {
		if c.Status == store.StatusDown {
			t.Errorf("%s is down: %s", c.Name, c.LastText)
		}
	}
}
