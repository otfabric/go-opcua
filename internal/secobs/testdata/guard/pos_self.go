// SPDX-License-Identifier: MIT

package fixture

// securityLimit guards itself: its callers need no guard.
func (s *Server) securityLimit(kind string) {
	if s.secq == nil {
		return
	}
	s.security(SecurityEvent{Kind: kind})
}

func (s *Server) Limit() { s.securityLimit("sessions") }

// Report takes an event and starts with the guard.
func (s *Server) Report(e SecurityEvent) {
	if s.secq == nil {
		return
	}
	s.security(e)
}
