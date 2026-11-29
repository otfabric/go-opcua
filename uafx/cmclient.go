// SPDX-License-Identifier: MIT

package uafx

import (
	"context"
	"fmt"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx/fxcmid"
	"github.com/otfabric/go-opcua/uafx/fxmethod"
	"github.com/otfabric/go-opcua/uamethod"
)

// EditConnectionConfigurationSets calls EditConnectionConfigurationSets of
// the ConnectionManager of the server (Part 81 §6.7.4, §12.3) with action
// for the ConnectionConfigurationSet Objects sets. It returns the status of
// the call, Good, Uncertain or Bad_UserAccessDenied (Table 81), and one
// result per set (Table 82).
func EditConnectionConfigurationSets(ctx context.Context, c *opcua.Client, action FxEdit, sets []*ua.NodeID) (ua.StatusCode, []ua.StatusCode, error) {
	return editSets(ctx, c, action, sets)
}

func editSets(ctx context.Context, c methodClient, action FxEdit, sets []*ua.NodeID) (ua.StatusCode, []ua.StatusCode, error) {
	in := fxmethod.ConnectionManagerTypeEditConnectionConfigurationSetsInput{Action: int32(action), ConnectionConfigurationSets: noNil(sets)}
	return cmCall(ctx, c, fxmethod.ConnectionManagerTypeEditConnectionConfigurationSets, fxcmid.FxRootConnectionManagerEditConnectionConfigurationSets, in.Pack(), len(sets))
}

// ProcessConnectionConfigurationSets calls ProcessConnectionConfigurationSets
// of the ConnectionManager of the server (Part 81 §6.7.5, §12.3) with
// action for the ConnectionConfigurationSet Objects sets. The Method
// returns once the processing started; the ConnectionConfigurationSet
// events (§8.7 to §8.9) and the state machines of the sets tell the
// outcome. It returns the status of the call (Table 85) and one result per
// set (Table 86).
func ProcessConnectionConfigurationSets(ctx context.Context, c *opcua.Client, action FxProcess, sets []*ua.NodeID) (ua.StatusCode, []ua.StatusCode, error) {
	return processSets(ctx, c, action, sets)
}

func processSets(ctx context.Context, c methodClient, action FxProcess, sets []*ua.NodeID) (ua.StatusCode, []ua.StatusCode, error) {
	in := fxmethod.ConnectionManagerTypeProcessConnectionConfigurationSetsInput{Action: int32(action), ConnectionConfigurationSets: noNil(sets)}
	return cmCall(ctx, c, fxmethod.ConnectionManagerTypeProcessConnectionConfigurationSets, fxcmid.FxRootConnectionManagerProcessConnectionConfigurationSets, in.Pack(), len(sets))
}

// ConnectionManagerNode returns the NodeId of FxRoot.ConnectionManager
// (Part 81 §12.3) on the server.
func ConnectionManagerNode(ctx context.Context, c *opcua.Client) (*ua.NodeID, error) {
	ns, err := cmNamespace(ctx, c)
	if err != nil {
		return nil, err
	}
	return ua.NewNumericNodeID(ns, fxcmid.FxRootConnectionManager), nil
}

func cmNamespace(ctx context.Context, c methodClient) (uint16, error) {
	nsa, err := c.NamespaceArray(ctx)
	if err != nil {
		return 0, fmt.Errorf("%w: NamespaceArray: %w", ErrCall, err)
	}
	for i, u := range nsa {
		if u == fxcmid.NamespaceURI && i <= 0xffff {
			return uint16(i), nil
		}
	}
	return 0, fmt.Errorf("%w: the server has no UAFX CM namespace", ErrCall)
}

// cmCall calls the Method method of FxRoot.ConnectionManager, whose contract
// is m, with the input arguments in for n sets.
func cmCall(ctx context.Context, c methodClient, m *uamethod.Method, method uint32, in []*ua.Variant, n int) (ua.StatusCode, []ua.StatusCode, error) {
	ns, err := cmNamespace(ctx, c)
	if err != nil {
		return 0, nil, err
	}
	res, err := call(ctx, c, ua.NewNumericNodeID(ns, fxcmid.FxRootConnectionManager), ua.NewNumericNodeID(ns, method), in)
	if err != nil {
		return 0, nil, fmt.Errorf("%s: %w", m.Name, err)
	}
	var results []ua.StatusCode
	if err := unpackOutputs(m, res, &results); err != nil {
		return 0, nil, err
	}
	if len(results) != n {
		return 0, nil, fmt.Errorf("%w: %s: %d results for %d sets", ErrCall, m.Name, len(results), n)
	}
	return res.StatusCode, results, nil
}
