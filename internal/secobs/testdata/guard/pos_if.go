// SPDX-License-Identifier: MIT

package fixture

// Serve builds inside an enclosing if G.
func (s *Server) Serve(conn uint32) {
	if s.secq != nil {
		s.security(SecurityEvent{Kind: "accepted", Keys: SecurityKeys{Connection: conn}})
	}
	work()
}
