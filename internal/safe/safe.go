// Package safe keeps one failed job from ending the whole program: a panic
// in a check or a background job is logged with its stack and ends only
// that job.
package safe

import (
	"context"
	"log/slog"
	"runtime/debug"
	"time"
)

// Recover ends a panic of the function that defers it and logs it:
//
//	defer safe.Recover(log, "reading a device")
//
// A nil log is the default one.
func Recover(log *slog.Logger, what string) {
	if r := recover(); r != nil {
		Log(log, what, r)
	}
}

// Log writes a recovered panic r with the stack.
func Log(log *slog.Logger, what string, r any) {
	if log == nil {
		log = slog.Default()
	}
	log.Error("internal error, this job was stopped", "job", what, "err", r, "stack", string(debug.Stack()))
}

// pause is the wait before a failed loop starts again (tests shorten it).
var pause = time.Minute

// Loop runs a background job that goes on until ctx ends; after a panic it
// is started again a minute later.
func Loop(ctx context.Context, log *slog.Logger, what string, run func(context.Context)) {
	for {
		if once(ctx, log, what, run) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(pause):
		}
	}
}

func once(ctx context.Context, log *slog.Logger, what string, run func(context.Context)) (ended bool) {
	defer Recover(log, what)
	run(ctx)
	return true
}
