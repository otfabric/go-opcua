// SPDX-License-Identifier: MIT

package fixture

// Start tests the observer of the configuration but does not return.
func (s *Server) Start() {
	o := s.cfg.securityObserver
	if o == nil {
		work()
	}
	s.secq = &queue[SecurityEvent]{} // want "exported Server.Start builds"
	go s.flush()                     // want "exported Server.Start builds"
}

func (s *Server) flush() { s.security(SecurityEvent{Kind: "flush"}) }
