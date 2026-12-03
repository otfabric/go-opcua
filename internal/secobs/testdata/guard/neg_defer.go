// SPDX-License-Identifier: MIT

package fixture

// Serve defers before the early return.
func (s *Server) Serve() {
	defer s.security(SecurityEvent{Kind: "closed"}) // want "exported Server.Serve builds"
	defer func() {
		s.security(SecurityEvent{Kind: "closed"}) // want "exported Server.Serve builds"
	}()
	if s.secq == nil {
		return
	}
	s.security(SecurityEvent{Kind: "accepted"})
}
