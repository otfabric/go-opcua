// SPDX-License-Identifier: MIT

package fixture

// securityLimit tests the observer but does not return.
func (s *Server) securityLimit(kind string) {
	if s.secq == nil {
		work()
	}
	s.security(SecurityEvent{Kind: kind})
}

func (s *Server) Limit() { s.securityLimit("sessions") } // want "exported Server.Limit builds"

// Report takes an event and does not start with the guard.
func (s *Server) Report(e SecurityEvent) {
	s.security(e) // want "exported Server.Report builds"
}

// EventKeys takes an event: callers outside the package cannot be guarded.
func EventKeys(e SecurityEvent) SecurityKeys { return e.Keys } // want "exported EventKeys takes or returns an event and does not start with an observer guard"
