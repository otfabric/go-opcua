// SPDX-License-Identifier: MIT

package server

import (
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// grantRoles grants the session sess the roles ActivateSession gives it.
func (s *Server) grantRoles(sc *uasc.SecureChannel, sess *session, identity ua.IdentityToken) {
	grant := s.rolesFor(sc, sess, identity)
	sess.rolesMu.Lock()
	defer sess.rolesMu.Unlock()
	grant()
}

// setRoles replaces the roles granted to s, as a change of its identity or of
// the RoleSet does.
func (s *session) setRoles(roles []*ua.NodeID) {
	s.rolesMu.Lock()
	s.roles = roles
	s.rolesMu.Unlock()
	s.rolesGen.Add(1)
}
