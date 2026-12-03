// SPDX-License-Identifier: MIT

package fixture

func (s *Server) securityChannel(conn uint32) {
	s.security(SecurityEvent{Kind: "channel", Keys: SecurityKeys{Connection: conn}})
}

// Start sets the hook only with an observer; the broker calls it with no
// guard of its own.
func (s *Server) Start() {
	if s.secq != nil {
		s.cb.channelSecurity = s.securityChannel
	}
}

func (b *broker) Open(conn uint32) {
	if report := b.channelSecurity; report != nil {
		report(conn)
	}
}
