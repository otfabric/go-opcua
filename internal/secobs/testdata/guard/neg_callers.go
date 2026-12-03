// SPDX-License-Identifier: MIT

package fixture

func (s *Server) connEvent(kind string) { s.security(SecurityEvent{Kind: kind}) }

func (s *Server) Accept() {
	if s.secq != nil {
		s.connEvent("accepted")
	}
}

// Close is a caller without a guard.
func (s *Server) Close() {
	s.connEvent("closed") // want "exported Server.Close builds a security event without an observer guard: neg_callers.go:15 connEvent -> neg_callers.go:5 security"
}

func (s *Server) serve() { s.connEvent("served") }

// Run calls serve, which calls connEvent, without a guard.
func (s *Server) Run() {
	s.serve() // want "Server.Run builds a security event without an observer guard: neg_callers.go:22 serve -> neg_callers.go:18 connEvent -> neg_callers.go:5 security"
}

// orphan builds and nothing in the package uses it.
func (s *Server) orphan() { // want "Server.orphan builds a security event and the package has no use of it to guard"
	s.security(SecurityEvent{Kind: "orphan"})
}
