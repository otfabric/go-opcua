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
//
// The channel of opc.https is one of all clients with its policy, and it proves
// nothing about one of them: their applications prove who they are with
// ActivateSession. What is decided by the security of the channel is decided for
// a request of an activated session bound to it, which checkSession sees to
// for every service but those of the Discovery and Session Service Sets, and
// requestSecurity for Methods.
func (s *Server) securityOf(sc *uasc.SecureChannel) channelsec.Security {
	if sc == nil {
		return channelsec.Message(ua.MessageSecurityModeNone)
	}
	if v, ok := s.overTLS.Load(sc); ok {
		return v.(channelsec.Security)
	}
	return channelsec.Message(sc.SecurityMode())
}

// requestSecurity returns the security of sc for a request of sess. Without an
// activated session that is bound to sc, it is the one of the mode alone: TLS of
// a channel whose client was not authenticated does not count.
func (s *Server) requestSecurity(sess *session, sc *uasc.SecureChannel) channelsec.Security {
	sec := s.securityOf(sc)
	if sess == nil || !sess.activated.Load() || sess.channel.Load() != sc {
		return channelsec.Message(sec.Mode)
	}
	return sec
}
