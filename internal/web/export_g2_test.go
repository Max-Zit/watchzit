package web

import "context"

// HoldPasswordChecks takes every password-check place of an address, as a
// burst of sign-ins from it would; the returned function gives them back.
func HoldPasswordChecks(ip string) func() {
	for passwordChecks.take(ip) {
	}
	return func() {
		for i := 0; i < maxPasswordChecksPerIP; i++ {
			passwordChecks.done(ip)
		}
	}
}

// ConsoleBackupSettingsForTest reads the saved console backup settings.
func (s *Server) ConsoleBackupSettingsForTest(ctx context.Context) ConsoleBackupSettings {
	return s.consoleBackupSettings(ctx)
}
