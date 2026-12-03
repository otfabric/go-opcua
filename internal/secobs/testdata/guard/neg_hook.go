// SPDX-License-Identifier: MIT

package fixture

func (s *Server) securityChannel(conn uint32) {
	s.security(SecurityEvent{Kind: "channel", Keys: SecurityKeys{Connection: conn}})
}

// Start sets the hook without an observer.
func (s *Server) Start() {
	s.cb.channelSecurity = s.securityChannel // want "exported Server.Start builds"
}

// Expr takes the emitter as a method expression.
func Expr() func(*Server, uint32) {
	return (*Server).securityChannel // want "exported Expr builds"
}

func (b *broker) Open(conn uint32) {
	if report := b.channelSecurity; report != nil {
		report(conn)
	}
}
