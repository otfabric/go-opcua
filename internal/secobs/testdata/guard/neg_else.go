// SPDX-License-Identifier: MIT

package fixture

// Serve builds in the else branch of if G.
func (s *Server) Serve() {
	if s.secq != nil {
		work()
	} else {
		s.security(SecurityEvent{Kind: "accepted"}) // want "exported Server.Serve builds"
	}
}
