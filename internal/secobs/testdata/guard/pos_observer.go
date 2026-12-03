// SPDX-License-Identifier: MIT

package fixture

// Start makes the queue and starts the goroutine that flushes it only with
// an observer in the configuration.
func (s *Server) Start() {
	o := s.cfg.securityObserver
	if o == nil {
		return
	}
	s.secq = &queue[SecurityEvent]{}
	go s.flush()
}

func (s *Server) flush() { s.security(SecurityEvent{Kind: "flush"}) }
