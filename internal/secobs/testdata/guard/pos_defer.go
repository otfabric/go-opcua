// SPDX-License-Identifier: MIT

package fixture

// Serve defers and starts goroutines under a guard.
func (s *Server) Serve() {
	if s.secq != nil {
		s.security(SecurityEvent{Kind: "accepted"})
		defer s.security(SecurityEvent{Kind: "closed"})
	}
	defer func() {
		if s.secq != nil {
			s.security(SecurityEvent{Kind: "closed"})
		}
	}()
	go func() {
		if s.secq == nil {
			return
		}
		s.security(SecurityEvent{Kind: "async"})
	}()
}
