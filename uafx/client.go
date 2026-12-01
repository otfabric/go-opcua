// SPDX-License-Identifier: MIT

package uafx

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/credentials"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx/fxacid"
	"github.com/otfabric/go-opcua/uafx/fxdataid"
	"github.com/otfabric/go-opcua/uafx/fxmethod"
	"github.com/otfabric/go-opcua/uamethod"
)

// ErrCall reports that a call of EstablishConnections or CloseConnections
// failed: the server has no UAFX namespaces, the AutomationComponent no such
// Method, or the call returned a Bad status or a result that does not
// decode. A Bad status of the call is in the chain: errors.As with a
// ua.StatusCode finds it.
var ErrCall = errors.New("uafx: call")

// methodClient is what the calls use of an opcua.Client.
type methodClient interface {
	NamespaceArray(ctx context.Context) ([]string, error)
	Browse(ctx context.Context, req *ua.BrowseRequest) (*ua.BrowseResponse, error)
	Call(ctx context.Context, req *ua.CallMethodRequest) (*ua.CallMethodResult, error)
}

var _ methodClient = (*opcua.Client)(nil)

// EstablishConnections calls the EstablishConnections Method of the
// AutomationComponent ac (Part 81 §6.2.4). It resolves the index of the UAFX
// Data namespace from the NamespaceArray of the server. A call the server
// aborted returns a result with Status Uncertain and the per-command results
// that tell what failed (§6.2.4.3.11); a Bad status of the call (Table 9) is
// an error. A request with a credential, such as the password of a broker in a
// PubSubConfiguration, is sent over an encrypted channel only
// (uamethod.ErrNotEncrypted).
func EstablishConnections(ctx context.Context, c *opcua.Client, ac *ua.NodeID, req *EstablishConnectionsRequest) (*EstablishConnectionsResult, error) {
	return establishConnections(ctx, c, ac, req)
}

func establishConnections(ctx context.Context, c methodClient, ac *ua.NodeID, req *EstablishConnectionsRequest) (*EstablishConnectionsResult, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: no request", ErrCall)
	}
	if err := credentials.Send(c, "EstablishConnections", req); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCall, err)
	}
	data, method, err := resolveMethod(ctx, c, ac, "EstablishConnections")
	if err != nil {
		return nil, err
	}
	args, err := EncodeEstablishConnectionsRequest(req, data)
	if err != nil {
		return nil, err
	}
	res, err := call(ctx, c, ac, method, args)
	if err != nil {
		return nil, err
	}
	out, err := DecodeEstablishConnectionsResult(res.OutputArguments, data)
	if err != nil {
		return nil, fmt.Errorf("%w: EstablishConnections: %w", ErrCall, err)
	}
	out.Status = res.StatusCode
	return out, nil
}

// CloseConnections calls the CloseConnections Method of the
// AutomationComponent ac (Part 81 §6.2.5) for the ConnectionEndpoints
// endpoints, with remove to remove what EstablishConnections created for
// them. It returns the status of the call, Good or Uncertain (Table 23),
// and one result per endpoint (Table 24).
func CloseConnections(ctx context.Context, c *opcua.Client, ac *ua.NodeID, endpoints []*ua.NodeID, remove bool) (ua.StatusCode, []ua.StatusCode, error) {
	return closeConnections(ctx, c, ac, endpoints, remove)
}

func closeConnections(ctx context.Context, c methodClient, ac *ua.NodeID, endpoints []*ua.NodeID, remove bool) (ua.StatusCode, []ua.StatusCode, error) {
	_, method, err := resolveMethod(ctx, c, ac, "CloseConnections")
	if err != nil {
		return 0, nil, err
	}
	in := fxmethod.AutomationComponentTypeCloseConnectionsInput{ConnectionEndpoints: noNil(endpoints), Remove: remove}
	res, err := call(ctx, c, ac, method, in.Pack())
	if err != nil {
		return 0, nil, err
	}
	var results []ua.StatusCode
	if err := unpackOutputs(fxmethod.AutomationComponentTypeCloseConnections, res, &results); err != nil {
		return 0, nil, err
	}
	if len(results) != len(endpoints) {
		return 0, nil, fmt.Errorf("%w: CloseConnections: %d results for %d endpoints", ErrCall, len(results), len(endpoints))
	}
	return res.StatusCode, results, nil
}

// unpackOutputs sets the variables dst from the output arguments of the
// result res of a call of m, in which a server may send a null array as the
// empty Variant (OPC 10000-6 §5.1.9). An error is ErrCall; the error of the
// contract is text, as a StatusCode in the chain is that of a call.
func unpackOutputs(m *uamethod.Method, res *ua.CallMethodResult, dst ...any) error {
	if slices.Contains(res.OutputArguments, nil) {
		return fmt.Errorf("%w: %s: no output argument %d", ErrCall, m.Name, slices.Index(res.OutputArguments, nil))
	}
	if err := m.UnpackArguments(true, m.NullArguments(true, res.OutputArguments), dst...); err != nil {
		return fmt.Errorf("%w: %s: %v", ErrCall, m.Name, err)
	}
	return nil
}

// noNil is the array of nodes, empty for nil: the client sends no null array.
func noNil(nodes []*ua.NodeID) []*ua.NodeID {
	if nodes == nil {
		return []*ua.NodeID{}
	}
	return nodes
}

// resolveMethod returns the index of the UAFX Data namespace and the
// Method name (in the AC namespace) of ac, an AutomationComponent or a
// ConfigurationData folder.
func resolveMethod(ctx context.Context, c methodClient, ac *ua.NodeID, name string) (uint16, *ua.NodeID, error) {
	if ac == nil {
		return 0, nil, fmt.Errorf("%w: no Object for %s", ErrCall, name)
	}
	nsa, err := c.NamespaceArray(ctx)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: NamespaceArray: %w", ErrCall, err)
	}
	data, acNS := -1, -1
	for i, u := range nsa {
		switch u {
		case fxdataid.NamespaceURI:
			data = i
		case fxacid.NamespaceURI:
			acNS = i
		}
	}
	if data < 0 || acNS < 0 || data > 0xffff || acNS > 0xffff {
		return 0, nil, fmt.Errorf("%w: the server has no UAFX Data and AC namespaces", ErrCall)
	}
	res, err := c.Browse(ctx, &ua.BrowseRequest{
		NodesToBrowse: []*ua.BrowseDescription{{
			NodeID: ac, BrowseDirection: ua.BrowseDirectionForward,
			ReferenceTypeID: ua.NewNumericNodeID(0, id.HasComponent), IncludeSubtypes: true,
			NodeClassMask: uint32(ua.NodeClassMethod), ResultMask: uint32(ua.BrowseResultMaskBrowseName),
		}},
	})
	if err != nil {
		return 0, nil, fmt.Errorf("%w: Browse: %w", ErrCall, err)
	}
	if len(res.Results) != 1 || res.Results[0] == nil {
		return 0, nil, fmt.Errorf("%w: Browse: %d results", ErrCall, len(res.Results))
	}
	if sc := res.Results[0].StatusCode; sc != ua.StatusOK {
		return 0, nil, fmt.Errorf("%w: Browse of %v: %w", ErrCall, ac, sc)
	}
	for _, r := range res.Results[0].References {
		if r != nil && r.BrowseName != nil && r.BrowseName.Name == name && int(r.BrowseName.NamespaceIndex) == acNS &&
			r.NodeID != nil && r.NodeID.NodeID != nil && r.NodeID.NamespaceURI == "" && r.NodeID.ServerIndex == 0 {
			return uint16(data), r.NodeID.NodeID, nil
		}
	}
	return 0, nil, fmt.Errorf("%w: %v has no %s Method", ErrCall, ac, name)
}

// call calls method on obj and returns its result unless its status is Bad.
func call(ctx context.Context, c methodClient, obj, method *ua.NodeID, args []*ua.Variant) (*ua.CallMethodResult, error) {
	res, err := c.Call(ctx, &ua.CallMethodRequest{ObjectID: obj, MethodID: method, InputArguments: args})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCall, err)
	}
	if res == nil {
		return nil, fmt.Errorf("%w: no result", ErrCall)
	}
	if res.StatusCode.Uint32()&0x80000000 != 0 {
		return nil, fmt.Errorf("%w: %w", ErrCall, res.StatusCode)
	}
	return res, nil
}
