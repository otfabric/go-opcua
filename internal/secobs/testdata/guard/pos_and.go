// SPDX-License-Identifier: MIT

package fixture

// Respond builds under a conjunction with G.
func (s *Server) Respond() {
	if s.secq != nil && s.cfg.responses {
		s.security(SecurityEvent{Kind: "response"})
	}
}

// RespondLate builds after an early return on a disjunction with !G.
func (s *Server) RespondLate() {
	if s.secq == nil || !s.cfg.responses {
		return
	}
	s.security(SecurityEvent{Kind: "response"})
}

// Inline builds on the right side of G &&.
func (s *Server) Inline() bool {
	return s.secq != nil && s.emitted()
}

// InlineNot builds on the right side of !G ||.
func (s *Server) InlineNot() bool {
	return s.secq == nil || s.emitted()
}

func (s *Server) emitted() bool {
	s.security(SecurityEvent{Kind: "inline"})
	return true
}
