package web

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
