// SPDX-License-Identifier: MIT

package fixture

// Respond builds under a disjunction with G.
func (s *Server) Respond() {
	if s.secq != nil || s.cfg.responses {
		s.security(SecurityEvent{Kind: "response"}) // want "exported Server.Respond builds"
	}
}

// RespondLate returns on a conjunction with !G.
func (s *Server) RespondLate() {
	if s.secq == nil && !s.cfg.responses {
		return
	}
	s.security(SecurityEvent{Kind: "response"}) // want "exported Server.RespondLate builds"
}

// Inline builds on the right side of !G &&.
func (s *Server) Inline() bool {
	return s.secq == nil && s.emitted() // want "exported Server.Inline builds"
}

func (s *Server) emitted() bool {
	s.security(SecurityEvent{Kind: "inline"})
	return true
}
