// SPDX-License-Identifier: MIT

package fxserver

import (
	"github.com/otfabric/go-opcua/internal/spacehook"
	"github.com/otfabric/go-opcua/server"
)

// namespaceOf returns the NameSpace at index idx of srv as the server's own
// code asks it: one of the application through the server's data executor,
// with a deadline, so that it never runs under the locks of this package.
func namespaceOf(srv *server.Server, idx int) (server.NameSpace, error) {
	ns, err := spacehook.Space(srv, idx)
	if err != nil {
		return nil, err
	}
	return ns.(server.NameSpace), nil
}
