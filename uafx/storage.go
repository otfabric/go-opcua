// SPDX-License-Identifier: MIT

package uafx

import (
	"context"
	"fmt"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/ua"
)

// SetStoredVariables calls the SetStoredVariables Method of the
// ConfigurationData folder of a FunctionalEntity (Part 81 §6.4.6.3): the
// server stores the current values of the configuration Variables vars,
// which the FunctionalEntity applies again after a power cycle. It returns
// the status of the call, Good or Uncertain (Table 51), and one result per
// Variable (Table 52). A Bad status of the call is an error.
func SetStoredVariables(ctx context.Context, c *opcua.Client, folder *ua.NodeID, vars []*ua.NodeID) (ua.StatusCode, []ua.StatusCode, error) {
	return storeCall(ctx, c, folder, "SetStoredVariables", vars)
}

// ClearStoredVariables calls the ClearStoredVariables Method of the
// ConfigurationData folder of a FunctionalEntity (Part 81 §6.4.6.4): the
// server removes the Variables vars from the Variables it applies after a
// power cycle. It returns the status of the call, Good or Uncertain, and
// one result per Variable. A Bad status of the call is an error.
func ClearStoredVariables(ctx context.Context, c *opcua.Client, folder *ua.NodeID, vars []*ua.NodeID) (ua.StatusCode, []ua.StatusCode, error) {
	return storeCall(ctx, c, folder, "ClearStoredVariables", vars)
}

func storeCall(ctx context.Context, c methodClient, folder *ua.NodeID, name string, vars []*ua.NodeID) (ua.StatusCode, []ua.StatusCode, error) {
	_, method, err := resolveMethod(ctx, c, folder, name)
	if err != nil {
		return 0, nil, err
	}
	if vars == nil {
		vars = []*ua.NodeID{}
	}
	res, err := call(ctx, c, folder, method, []*ua.Variant{ua.MustVariant(vars)})
	if err != nil {
		return 0, nil, err
	}
	if len(res.OutputArguments) != 1 || res.OutputArguments[0] == nil {
		return 0, nil, fmt.Errorf("%w: %s: %d output arguments", ErrCall, name, len(res.OutputArguments))
	}
	var results []ua.StatusCode
	switch v := res.OutputArguments[0].Value().(type) {
	case []ua.StatusCode:
		results = v
	case nil:
	default:
		return 0, nil, fmt.Errorf("%w: %s: Results is %T", ErrCall, name, v)
	}
	// "If populated, the length of the array shall match the length of"
	// the input array (§6.4.6.3, §6.4.6.4).
	if results != nil && len(results) != len(vars) {
		return 0, nil, fmt.Errorf("%w: %s: %d results for %d Variables", ErrCall, name, len(results), len(vars))
	}
	return res.StatusCode, results, nil
}

// ListStoredVariables calls the ListStoredVariables Method of the
// ConfigurationData folder of a FunctionalEntity (Part 81 §6.4.6.5): the
// stored configuration Variables of the FunctionalEntity and its
// SubFunctionalEntities, each with its stored value. A Bad status of the
// call is an error.
func ListStoredVariables(ctx context.Context, c *opcua.Client, folder *ua.NodeID) ([]*NodeIDValuePair, error) {
	return listStored(ctx, c, folder)
}

func listStored(ctx context.Context, c methodClient, folder *ua.NodeID) ([]*NodeIDValuePair, error) {
	data, method, err := resolveMethod(ctx, c, folder, "ListStoredVariables")
	if err != nil {
		return nil, err
	}
	res, err := call(ctx, c, folder, method, nil)
	if err != nil {
		return nil, err
	}
	if len(res.OutputArguments) != 1 || res.OutputArguments[0] == nil {
		return nil, fmt.Errorf("%w: ListStoredVariables: %d output arguments", ErrCall, len(res.OutputArguments))
	}
	out, err := decodeAll[*NodeIDValuePair](dataCodec(data), res.OutputArguments[0], "StoredVariables")
	if err != nil {
		return nil, fmt.Errorf("%w: ListStoredVariables: %w", ErrCall, err)
	}
	return out, nil
}
