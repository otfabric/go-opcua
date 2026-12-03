// SPDX-License-Identifier: MIT

package fixture

func channelEvent(e SecurityEvent, conn uint32) SecurityEvent {
	e.Keys.Connection = conn
	return e
}

// Open fills in the event before the guard.
func (s *Server) Open(conn uint32) {
	var e SecurityEvent
	e = channelEvent(e, conn) // want "exported Server.Open builds"
	if s.secq != nil {
		s.security(e)
	}
}
