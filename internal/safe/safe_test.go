package safe

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestRecover(t *testing.T) {
	var out bytes.Buffer
	log := slog.New(slog.NewTextHandler(&out, nil))
	func() {
		defer Recover(log, "a job")
		var m map[string]int
		m["x"] = 1
	}()
	for _, w := range []string{"a job", "nil map", "safe_test.go"} {
		if !strings.Contains(out.String(), w) {
			t.Errorf("the log lacks %q: %s", w, out.String())
		}
	}
	func() { defer Recover(nil, "nothing happened") }()
}

func TestLoopStartsAgain(t *testing.T) {
	old := pause
	pause = time.Millisecond
	defer func() { pause = old }()
	log := slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))
	runs := 0
	Loop(context.Background(), log, "x", func(context.Context) {
		if runs++; runs < 3 {
			panic("again")
		}
	})
	if runs != 3 {
		t.Fatalf("%d runs, want 3", runs)
	}
	ctx, cancel := context.WithCancel(context.Background())
	Loop(ctx, log, "x", func(context.Context) { cancel(); panic("at the end") })
}
