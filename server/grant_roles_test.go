// SPDX-License-Identifier: MIT

package server

import (
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// grantRoles grants the session sess the roles ActivateSession gives it.
func (s *Server) grantRoles(sc *uasc.SecureChannel, sess *session, identity ua.IdentityToken) {
	s.rolesFor(sc, sess, identity)()
}
