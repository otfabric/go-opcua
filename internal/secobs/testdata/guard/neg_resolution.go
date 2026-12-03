// SPDX-License-Identifier: MIT

package fixture

import "example.com/ext"

type emitter interface{ emit() }

func (s *Server) emit() { s.security(SecurityEvent{Kind: "emit"}) }

// Emit calls the emitter through an interface.
func (s *Server) Emit() {
	var x emitter = s
	x.emit() // want "exported Server.Emit builds"
}

// External calls a method of that name on a type the check cannot see.
func External(x ext.Thing) {
	x.emit() // want "exported External builds"
}
