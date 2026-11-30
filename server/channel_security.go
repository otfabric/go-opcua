// SPDX-License-Identifier: MIT

package server

import (
	"github.com/otfabric/go-opcua/internal/channelsec"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// securityOf returns the security of the channel sc, that of no security for
// nil. TLS of an opc.wss connection, with a secure conversation, is not part of
// it: the mode tells what protects the messages there.
func (s *Server) securityOf(sc *uasc.SecureChannel) channelsec.Security {
	if sc == nil {
		return channelsec.Message(ua.MessageSecurityModeNone)
	}
	if v, ok := s.overTLS.Load(sc); ok {
		return v.(channelsec.Security)
	}
	return channelsec.Message(sc.SecurityMode())
}
