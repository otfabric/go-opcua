// SPDX-License-Identifier: MIT

package fixture

// connEvent builds without a guard: every caller has one.
func (s *Server) connEvent(kind string) { s.security(SecurityEvent{Kind: kind}) }

func (s *Server) Accept() {
	if s.secq != nil {
		s.connEvent("accepted")
	}
}

func (s *Server) Close() {
	if s.secq == nil {
		return
	}
	s.connEvent("closed")
}

// serve is guarded by its only caller, and so is connEvent through it.
func (s *Server) serve() { s.connEvent("served") }

func (s *Server) Run() {
	if s.secq != nil {
		s.serve()
	}
}
