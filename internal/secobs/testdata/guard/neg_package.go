// SPDX-License-Identifier: MIT

package fixture

// initial is built when the package is initialized, observer or not.
var initial = SecurityEvent{Kind: "initial"} // want "a package-level declaration builds a security event"

func (s *Server) Use() {
	if s.secq != nil {
		s.security(initial)
	}
}
