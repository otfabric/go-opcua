// SPDX-License-Identifier: MIT

package fxserver

import (
	"context"

	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uamethod"
)

// unpack sets in, the Input of the contract m, from the input arguments args
// of a call. An empty Variant is the null value of an argument that has one
// (OPC 10000-6 §5.1.9), as it is for the Call service. An argument the
// contract refuses is Bad_InvalidArgument with its inputArgumentResult (OPC
// 10000-4 §5.12.2.4, Tables 61 and 62): the Call service checked the
// built-in type and whether there is an array, the contract checks its
// dimensions too.
func unpack(ctx context.Context, m *uamethod.Method, args []*ua.Variant, in interface{ Unpack([]*ua.Variant) error }) ua.StatusCode {
	if err := in.Unpack(m.NullArguments(false, args)); err != nil {
		return server.ArgumentStatus(ctx, err)
	}
	return ua.StatusOK
}
