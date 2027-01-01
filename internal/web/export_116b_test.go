package web

// HoldConfigDiff takes the place of a comparison of two configurations; the
// returned function gives it back.
func HoldConfigDiff() func() {
	configDiffs <- struct{}{}
	return func() { <-configDiffs }
}

// EnrollFailures is how many addresses with refused enrollment codes are
// remembered.
func (s *Server) EnrollFailures() int {
	s.enrollFails.mu.Lock()
	defer s.enrollFails.mu.Unlock()
	return len(s.enrollFails.m)
}
