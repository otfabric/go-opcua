// SPDX-License-Identifier: MIT

// Package nodeids resolves the ExpandedNodeIds of Service responses.
package nodeids

import "github.com/otfabric/go-opcua/ua"

// Local returns the NodeId of e on the Server the response is of, nil for a
// Node of another Server ("All remote Servers have indexes greater than 0",
// OPC 10000-4 §7.16) and for one with a NamespaceUri, whose NamespaceIndex
// "shall be ignored" (OPC 10000-6 §5.2.2.10): the client resolves the URIs it
// knows, so that such a URI is of no namespace of its Server.
func Local(e *ua.ExpandedNodeID) *ua.NodeID {
	if e == nil || e.ServerIndex != 0 || e.NamespaceURI != "" {
		return nil
	}
	return e.NodeID
}

// Target returns the NodeId of the Node a reference leads to on the Server the
// response is of, nil as Local does.
func Target(r *ua.ReferenceDescription) *ua.NodeID {
	if r == nil {
		return nil
	}
	return Local(r.NodeID)
}
