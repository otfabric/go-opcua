// SPDX-License-Identifier: MIT

package fixture

// Serve builds after an early return without an observer.
func (s *Server) Serve() {
	if s.secq == nil {
		return
	}
	s.security(SecurityEvent{Kind: "accepted"})
}

// Later builds after the early return of a function literal.
func (s *Server) Later() func() {
	return func() {
		if s.secq == nil {
			return
		}
		s.security(SecurityEvent{Kind: "later"})
	}
}

// Switch builds after the early return of a case.
func (s *Server) Switch(k int) {
	switch k {
	case 1:
		if s.secq == nil {
			return
		}
		s.security(SecurityEvent{Kind: "one"})
	}
}
