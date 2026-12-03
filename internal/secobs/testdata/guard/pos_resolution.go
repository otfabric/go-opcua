// SPDX-License-Identifier: MIT

package fixture

// config has a method of the same name as an emitter: it is not one.
type config struct{}

func (c *config) security() bool { return c != nil }

func Check(c *config) bool { return c.security() }

type emitter interface{ emit() }

func (s *Server) emit() { s.security(SecurityEvent{Kind: "emit"}) }

// Emit calls the emitter through an interface, under a guard.
func (s *Server) Emit() {
	var x emitter = s
	if s.secq != nil {
		x.emit()
	}
}
