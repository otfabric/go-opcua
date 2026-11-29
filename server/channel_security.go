// SPDX-License-Identifier: MIT

package server

import (
	"sync"

	"github.com/otfabric/go-opcua/internal/channelsec"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// overTLS has the channelsec.Security of the virtual channels
// (newVirtualChannels) by their *uasc.SecureChannel, as long as they are open.
// Nothing else enters it: no header, no URL and no option of the application.
var overTLS sync.Map

// securityOf returns the security of the channel sc, that of no security for
// nil. TLS of an opc.wss connection, with a secure conversation, is not part of
// it: the mode tells what protects the messages there.
func securityOf(sc *uasc.SecureChannel) channelsec.Security {
	if sc == nil {
		return channelsec.Message(ua.MessageSecurityModeNone)
	}
	if v, ok := overTLS.Load(sc); ok {
		return v.(channelsec.Security)
	}
	return channelsec.Message(sc.SecurityMode())
}
