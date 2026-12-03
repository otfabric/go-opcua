// SPDX-License-Identifier: MIT

package fixture

// Serve builds without the if.
func (s *Server) Serve(conn uint32) {
	s.security(SecurityEvent{Kind: "accepted", Keys: SecurityKeys{Connection: conn}}) // want "exported Server.Serve builds a security event without an observer guard"
	work()
}
