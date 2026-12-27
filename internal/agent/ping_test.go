package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/max-zit/watchzit/internal/proto"
)

// TestSilentConnection: when the server does not answer any more, though
// the connection takes writes, the agent ends the session and can connect
// again; a server that answers keeps it.
func TestSilentConnection(t *testing.T) {
	old := pingTimeout
	pingTimeout = 500 * time.Millisecond
	defer func() { pingTimeout = old }()
	for name, answers := range map[string]bool{"silent": false, "answering": true} {
		stop := make(chan struct{})
		s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ws, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer ws.CloseNow()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go func() { <-stop; cancel() }()
			for n := 0; answers || n < 1; n++ {
				if _, _, err := ws.Read(ctx); err != nil {
					return
				}
			}
			<-stop
		}))
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(s.Certificate().Raw)
		a := &Agent{Cfg: &Config{ServerURL: s.URL, Fingerprint: hex.EncodeToString(sum[:])}, key: key, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
			Sample:  func(context.Context, []string) *proto.Report { return &proto.Report{} },
			Events:  func(ctx context.Context) []proto.Event { return nil },
			Collect: func(context.Context) *proto.Inventory { return &proto.Inventory{} }}
		a.coll = newCollectorRun(quiet)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second) // the first report comes after 3 s
		start := time.Now()
		err = a.session(ctx)
		if ended := ctx.Err() == nil; ended == answers || err == nil {
			t.Errorf("%s: the session ended after %v: %v", name, time.Since(start), err)
		}
		cancel()
		close(stop)
		a.coll.close()
		s.Close()
	}
}
