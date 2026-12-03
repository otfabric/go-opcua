// SPDX-License-Identifier: MIT

package fixture

// Serve builds before the early return.
func (s *Server) Serve() {
	s.security(SecurityEvent{Kind: "before"}) // want "exported Server.Serve builds"
	if s.secq == nil {
		return
	}
	s.security(SecurityEvent{Kind: "accepted"})
}

// NoReturn tests the observer but does not return.
func (s *Server) NoReturn() {
	if s.secq == nil {
		work()
	}
	s.security(SecurityEvent{Kind: "accepted"}) // want "exported Server.NoReturn builds"
}

// Later builds after a function literal that returns, not after a return.
func (s *Server) Later() {
	f := func() {
		if s.secq == nil {
			return
		}
	}
	f()
	s.security(SecurityEvent{Kind: "later"}) // want "exported Server.Later builds"
}

// Switch builds in another case than the one that returns.
func (s *Server) Switch(k int) {
	switch k {
	case 1:
		if s.secq == nil {
			return
		}
	case 2:
		s.security(SecurityEvent{Kind: "two"}) // want "exported Server.Switch builds"
	}
}
