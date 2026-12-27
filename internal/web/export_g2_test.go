package web

import (
	"context"
	"net/http"

	"github.com/max-zit/watchzit/internal/proto"
	"github.com/max-zit/watchzit/internal/store"
)

// HoldPasswordChecks takes every password-check place of an address, as a
// burst of sign-ins from it would; the returned function gives them back.
func HoldPasswordChecks(ip string) func() {
	for passwordChecks.take(ip) {
	}
	return func() {
		for i := 0; i < passwordChecks.max; i++ {
			passwordChecks.done(ip)
		}
	}
}

// ConsoleBackupSettingsForTest reads the saved console backup settings.
func (s *Server) ConsoleBackupSettingsForTest(ctx context.Context) ConsoleBackupSettings {
	b, _ := s.consoleBackupSettings(ctx)
	return b
}

// PasswordCheckKey is what the per-client limit of password checks counts by.
func PasswordCheckKey(ip string) string { return clientKey(ip) }

// PasswordChecksPerClient is the per-client limit of password checks.
func PasswordChecksPerClient() int { return passwordChecks.max }

// AgentUpdateFailedForTest records an update result an agent reported.
func (s *Server) AgentUpdateFailedForTest(ctx context.Context, deviceID int64, version, msg string) {
	s.agentUpdateFailed(ctx, &agentConn{deviceID: deviceID}, proto.AgentUpdateResult{Version: version, Error: msg})
}

// AgentUpdateFailures is what the Agents page shows of failed updates.
func AgentUpdateFailures() map[int64]string { return agentUpdateFailuresCopy() }

// ClearAgentUpdateFailure forgets a device's failed update.
func ClearAgentUpdateFailure(deviceID int64) { clearAgentUpdateFailure(deviceID) }

// IdempotentForTest wraps h as the API does for Idempotency-Key, as if the
// request came with the token tokenID.
func (s *Server) IdempotentForTest(tokenID int64, h http.HandlerFunc) http.Handler {
	inner := s.idempotent(h)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inner(w, r.WithContext(context.WithValue(r.Context(), ctxAPIKey{}, &store.APIToken{ID: tokenID})))
	})
}

// RunBackupNow runs a console backup and waits for it.
func (s *Server) RunBackupNow(ctx context.Context) { s.runBackup(ctx, "test") }

// LocalBackupsEncrypted tells for each local backup, newest first, whether
// it is encrypted.
func (s *Server) LocalBackupsEncrypted() (out []bool) {
	for _, f := range s.localBackups() {
		out = append(out, f.Encrypted)
	}
	return out
}
