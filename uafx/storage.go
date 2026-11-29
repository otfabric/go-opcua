// SPDX-License-Identifier: MIT

package uafx

import (
	"context"
	"fmt"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx/fxmethod"
	"github.com/otfabric/go-opcua/uamethod"
)

// SetStoredVariables calls the SetStoredVariables Method of the
// ConfigurationData folder of a FunctionalEntity (Part 81 §6.4.6.3): the
// server stores the current values of the configuration Variables vars,
// which the FunctionalEntity applies again after a power cycle. It returns
// the status of the call, Good or Uncertain (Table 51), and one result per
// Variable (Table 52). A Bad status of the call is an error.
func SetStoredVariables(ctx context.Context, c *opcua.Client, folder *ua.NodeID, vars []*ua.NodeID) (ua.StatusCode, []ua.StatusCode, error) {
	return setStored(ctx, c, folder, vars)
}

func setStored(ctx context.Context, c methodClient, folder *ua.NodeID, vars []*ua.NodeID) (ua.StatusCode, []ua.StatusCode, error) {
	in := fxmethod.ConfigurationDataFolderTypeSetStoredVariablesInput{VariablesToStore: noNil(vars)}
	return storeCall(ctx, c, folder, fxmethod.ConfigurationDataFolderTypeSetStoredVariables, in.Pack(), len(vars))
}

// ClearStoredVariables calls the ClearStoredVariables Method of the
// ConfigurationData folder of a FunctionalEntity (Part 81 §6.4.6.4): the
// server removes the Variables vars from the Variables it applies after a
// power cycle. It returns the status of the call, Good or Uncertain, and
// one result per Variable. A Bad status of the call is an error.
func ClearStoredVariables(ctx context.Context, c *opcua.Client, folder *ua.NodeID, vars []*ua.NodeID) (ua.StatusCode, []ua.StatusCode, error) {
	return clearStored(ctx, c, folder, vars)
}

func clearStored(ctx context.Context, c methodClient, folder *ua.NodeID, vars []*ua.NodeID) (ua.StatusCode, []ua.StatusCode, error) {
	in := fxmethod.ConfigurationDataFolderTypeClearStoredVariablesInput{VariablesToClear: noNil(vars)}
	return storeCall(ctx, c, folder, fxmethod.ConfigurationDataFolderTypeClearStoredVariables, in.Pack(), len(vars))
}

// storeCall calls the Method of the contract m of folder with the input
// arguments in for n Variables.
func storeCall(ctx context.Context, c methodClient, folder *ua.NodeID, m *uamethod.Method, in []*ua.Variant, n int) (ua.StatusCode, []ua.StatusCode, error) {
	_, method, err := resolveMethod(ctx, c, folder, m.Name)
	if err != nil {
		return 0, nil, err
	}
	res, err := call(ctx, c, folder, method, in)
	if err != nil {
		return 0, nil, err
	}
	var results []ua.StatusCode
	if err := unpackOutputs(m, res, &results); err != nil {
		return 0, nil, err
	}
	// "If populated, the length of the array shall match the length of"
	// the input array (§6.4.6.3, §6.4.6.4).
	if results != nil && len(results) != n {
		return 0, nil, fmt.Errorf("%w: %s: %d results for %d Variables", ErrCall, m.Name, len(results), n)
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
	var eos []*ua.ExtensionObject
	if err := unpackOutputs(fxmethod.ConfigurationDataFolderTypeListStoredVariables, res, &eos); err != nil {
		return nil, err
	}
	out, err := decodeAll[*NodeIDValuePair](dataCodec(data), eos, "StoredVariables")
	if err != nil {
		return nil, fmt.Errorf("%w: ListStoredVariables: %w", ErrCall, err)
	}
	return out, nil
}
