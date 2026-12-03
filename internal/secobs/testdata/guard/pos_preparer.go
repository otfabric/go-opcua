// SPDX-License-Identifier: MIT

package fixture

// watch wraps h to report what it refuses; it is used only with an
// observer.
func (s *Server) watch(h func() error) func() error {
	return func() error {
		err := h()
		if err != nil && s.secq != nil {
			s.security(SecurityEvent{Kind: "refused"})
		}
		return err
	}
}

func (s *Server) Send(h func() error) error {
	if s.secq != nil && h != nil {
		h = s.watch(h)
	}
	return h()
}
