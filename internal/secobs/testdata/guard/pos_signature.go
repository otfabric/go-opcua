// SPDX-License-Identifier: MIT

package fixture

// channelEvent fills in an event: an emitter by its signature.
func channelEvent(e SecurityEvent, conn uint32) SecurityEvent {
	e.Keys.Connection = conn
	return e
}

func (s *Server) Open(conn uint32) {
	if s.secq != nil {
		var e SecurityEvent
		s.security(channelEvent(e, conn))
	}
}
