// SPDX-License-Identifier: MIT

// Package fxredact makes the arguments of EstablishConnections fit for audit events.
package fxredact

import (
	"slices"

	"github.com/otfabric/go-opcua/internal/credentials"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
)

// Establish returns the input arguments args of EstablishConnections, whose structures
// are of the namespace data, without credentials (credentials.Clear). Arguments that cannot
// be decoded, such as those of a refused call, are null where they may have one. args
// is not changed.
func Establish(args []*ua.Variant, data uint16) []*ua.Variant {
	if req, err := uafx.DecodeEstablishConnectionsRequest(args, data); err == nil {
		if !credentials.In(req) {
			return args
		}
		credentials.Clear(req)
		if out, err := uafx.EncodeEstablishConnectionsRequest(req, data); err == nil {
			return out
		}
	}
	out := slices.Clone(args)
	for i, a := range out {
		if credentials.In(a) {
			out[i] = ua.MustVariant(nil)
		}
	}
	return out
}
