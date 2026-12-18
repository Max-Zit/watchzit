package web

import "context"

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
	return s.consoleBackupSettings(ctx)
}

// PasswordCheckKey is what the per-client limit of password checks counts by.
func PasswordCheckKey(ip string) string { return clientKey(ip) }

// PasswordChecksPerClient is the per-client limit of password checks.
func PasswordChecksPerClient() int { return passwordChecks.max }
