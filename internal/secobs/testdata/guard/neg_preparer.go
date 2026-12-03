// SPDX-License-Identifier: MIT

package fixture

func (s *Server) watch(h func() error) func() error {
	return func() error {
		err := h()
		if err != nil && s.secq != nil {
			s.security(SecurityEvent{Kind: "refused"})
		}
		return err
	}
}

// Send wraps every handler.
func (s *Server) Send(h func() error) error {
	h = s.watch(h) // want "exported Server.Send builds a security event without an observer guard: neg_preparer.go:17 watch -> neg_preparer.go:5 prepares observation"
	return h()
}
