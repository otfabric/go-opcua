// SPDX-License-Identifier: MIT

package fxserver_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
	"github.com/otfabric/go-opcua/uafx/fxacid"
	"github.com/otfabric/go-opcua/uafx/fxcm"
	"github.com/otfabric/go-opcua/uafx/fxcmid"
	"github.com/otfabric/go-opcua/uafx/fxdataid"
	"github.com/otfabric/go-opcua/uafx/fxmethod"
	"github.com/otfabric/go-opcua/uafx/fxserver"
	"github.com/otfabric/go-opcua/uafx/fxstore"
	"github.com/otfabric/go-opcua/uamethod"
)

// callRaw calls a Method and returns its result.
func callRaw(t *testing.T, c *opcua.Client, obj, method *ua.NodeID, args ...*ua.Variant) *ua.CallMethodResult {
	t.Helper()
	res, err := c.Call(context.Background(), &ua.CallMethodRequest{ObjectID: obj, MethodID: method, InputArguments: args})
	require.NoError(t, err)
	return res
}

// requireInvalid requires the result of OPC 10000-4 §5.12.2.4 (Tables 61
// and 62) of invalid arguments.
func requireInvalid(t *testing.T, res *ua.CallMethodResult, args ...ua.StatusCode) {
	t.Helper()
	require.Equal(t, ua.StatusBadInvalidArgument, res.StatusCode)
	require.Equal(t, args, res.InputArgumentResults)
	require.Empty(t, res.OutputArguments)
}

// matrix is an array of NodeIds of two dimensions, which the Call service
// takes for the array a Method declares and the contract does not.
func matrix(n *ua.NodeID) *ua.Variant { return ua.MustVariant([][]*ua.NodeID{{n}, {n}}) }

// TestEstablishArgumentResults: the inputArgumentResults of an
// EstablishConnections whose arguments are not those of its declaration or
// of its CommandMask (Part 81 Tables 8 and 9).
func TestEstablishArgumentResults(t *testing.T) {
	t.Parallel()
	good, rng, typ, dec := ua.StatusOK, ua.StatusBadOutOfRange, ua.StatusBadTypeMismatch, ua.StatusBadDecodingError
	f := newFX(t, fxserver.ConnectionOptions{CommandBundleRequired: true, Store: &fxstore.MemoryStore{}})
	obj := f.id(ctlID)
	method := f.child(t, obj, "EstablishConnections")
	full := func(mod func(r *uafx.EstablishConnectionsRequest)) []*ua.Variant {
		r := f.fullRequest("X")
		mod(r)
		args, err := uafx.EncodeEstablishConnectionsRequest(r, f.ns.Data)
		require.NoError(t, err)
		return args
	}
	with := func(i int, v *ua.Variant) []*ua.Variant {
		args := full(func(*uafx.EstablishConnectionsRequest) {})
		args[i] = v
		return args
	}
	eos := func(enc uint32, body ...byte) *ua.Variant {
		return ua.MustVariant([]*ua.ExtensionObject{{
			EncodingMask: ua.ExtensionObjectBinary, TypeID: ua.NewNumericExpandedNodeID(f.ns.Data, enc), Value: body,
		}})
	}
	for name, tc := range map[string]struct {
		args []*ua.Variant
		want []ua.StatusCode
	}{
		"no command": {full(func(r *uafx.EstablishConnectionsRequest) { r.CommandMask = 0 }), []ua.StatusCode{rng, good, good, good, good}},
		"reserved":   {full(func(r *uafx.EstablishConnectionsRequest) { r.CommandMask |= 1 << 9 }), []ua.StatusCode{rng, good, good, good, good}},
		"bundle": {full(func(r *uafx.EstablishConnectionsRequest) { r.CommandMask &^= uafx.SetCommunicationConfigurationCmd }),
			[]ua.StatusCode{rng, good, good, good, good}},
		"assets and ids": {full(func(r *uafx.EstablishConnectionsRequest) {
			r.AssetVerifications = []*uafx.AssetVerification{{AssetToVerify: f.id(pumpID)}}
			r.ReserveCommunicationIDs = nil
		}), []ua.StatusCode{good, rng, good, rng, good}},
		"endpoints": {full(func(r *uafx.EstablishConnectionsRequest) { r.ConnectionEndpointConfigurations = nil }),
			[]ua.StatusCode{good, good, rng, good, good}},
		"a null endpoint": {full(func(r *uafx.EstablishConnectionsRequest) {
			r.ConnectionEndpointConfigurations[0].ConnectionEndpoint = nil
		}),
			[]ua.StatusCode{good, good, rng, good, good}},
		"two configurations": {full(func(r *uafx.EstablishConnectionsRequest) {
			r.CommunicationConfigurations = append(r.CommunicationConfigurations, r.CommunicationConfigurations[0])
		}), []ua.StatusCode{good, good, good, good, rng}},
		// The Call service, before the handler.
		"mask type": {with(0, ua.MustVariant(int32(1))), []ua.StatusCode{typ, good, good, good, good}},
		// The contract.
		"two dimensions": {with(1, ua.MustVariant([][]*ua.ExtensionObject{{ua.NewExtensionObject(nil)}})), []ua.StatusCode{good, typ, good, good, good}},
		// The structures.
		"another structure":    {with(1, eos(fxdataid.PubSubCommunicationConfigurationDataTypeEncodingDefaultBinary)), []ua.StatusCode{good, typ, good, good, good}},
		"not a structure":      {with(2, eos(fxdataid.FxCommandMask)), []ua.StatusCode{good, good, typ, good, good}},
		"truncated":            {with(2, eos(fxdataid.ConnectionEndpointConfigurationDataTypeEncodingDefaultBinary, 1, 2)), []ua.StatusCode{good, good, dec, good, good}},
		"truncated ids":        {with(3, eos(fxdataid.PubSubReserveCommunicationIDsDataTypeEncodingDefaultBinary, 1)), []ua.StatusCode{good, good, good, dec, good}},
		"truncated comm confs": {with(4, eos(fxdataid.PubSubCommunicationConfigurationDataTypeEncodingDefaultBinary, 1)), []ua.StatusCode{good, good, good, good, dec}},
	} {
		t.Run(name, func(t *testing.T) { requireInvalid(t, callRaw(t, f.c, obj, method, tc.args...), tc.want...) })
	}
	res := callRaw(t, f.c, obj, method, with(0, ua.MustVariant(uint32(0)))[:4]...)
	assert.Equal(t, ua.StatusBadArgumentsMissing, res.StatusCode)

	// CloseConnections.
	method = f.child(t, obj, "CloseConnections")
	requireInvalid(t, callRaw(t, f.c, obj, method, matrix(f.id(presetID)), ua.MustVariant(true)), typ, good)
	res = callRaw(t, f.c, obj, method, &ua.Variant{}, ua.MustVariant(true))
	require.Equal(t, ua.StatusOK, res.StatusCode, "an empty Variant is the null array")

	// SetStoredVariables and ClearStoredVariables (§6.4.6).
	folder := f.id(motionCfgID)
	for _, name := range []string{"SetStoredVariables", "ClearStoredVariables"} {
		requireInvalid(t, callRaw(t, f.c, folder, f.child(t, folder, name), matrix(f.id(gainID))), typ)
	}
}

// TestControlArgumentResults: ReassignControl with a null or a non-existing
// LockContext (Part 81 Table 70).
func TestControlArgumentResults(t *testing.T) {
	t.Parallel()
	f := newControlFX(t, fxserver.ConnectionOptions{})
	a := f.client(t, appA)
	require.Equal(t, int32(0), f.lockStatus(t, a, controlID, controlID+establishCtl, ""))
	for _, v := range []*ua.Variant{{}, ua.MustVariant(""), ua.MustVariant(unknownNodeID)} {
		requireInvalid(t, callRaw(t, a, f.id(controlID), f.id(controlID+reassignCtl), v), ua.StatusBadOutOfRange)
	}
	requireInvalid(t, callRaw(t, a, f.id(controlID), f.id(controlID+reassignCtl), ua.MustVariant([]string{"x"})), ua.StatusBadTypeMismatch)
}

// TestCMArgumentResults: the Methods of the ConnectionManager (Part 81
// §6.7.4, §6.7.5) and CloseAndUpdate of its file (F.3.3).
func TestCMArgumentResults(t *testing.T) {
	t.Parallel()
	good, rng, typ := ua.StatusOK, ua.StatusBadOutOfRange, ua.StatusBadTypeMismatch
	f := newCMFX(t, fxserver.ConnectionManagerOptions{Editable: true, File: true})
	cm := ua.NewNumericNodeID(f.ns.CM, fxcmid.FxRootConnectionManager)
	edit := ua.NewNumericNodeID(f.ns.CM, fxcmid.FxRootConnectionManagerEditConnectionConfigurationSets)
	process := ua.NewNumericNodeID(f.ns.CM, fxcmid.FxRootConnectionManagerProcessConnectionConfigurationSets)
	sets := ua.MustVariant([]*ua.NodeID{f.set})
	requireInvalid(t, callRaw(t, f.c, cm, edit, ua.MustVariant(int32(7)), sets), rng, good)
	requireInvalid(t, callRaw(t, f.c, cm, edit, ua.MustVariant(int32(uafx.StartEditing)), matrix(f.set)), good, typ)
	requireInvalid(t, callRaw(t, f.c, cm, process, ua.MustVariant(int32(uafx.ActionEstablishConnections)), matrix(f.set)), good, typ)
	// §6.7.5.2, Table 85.
	res := callRaw(t, f.c, cm, process, ua.MustVariant(int32(99)), sets)
	require.Equal(t, ua.StatusBadNotSupported, res.StatusCode)
	require.Empty(t, res.InputArgumentResults)

	file := ua.NewStringNodeID(f.ns.CM, "cm.File")
	m := func(name string) *ua.NodeID { return ua.NewStringNodeID(f.ns.CM, "cm.File."+name) }
	body, err := fxcm.EncodeFile([]*uafx.ConnectionConfigurationSetConf{cmConf("Line2"), cmConf("Line1")})
	require.NoError(t, err)
	res = callRaw(t, f.c, file, m("Open"), ua.MustVariant(uint8(0x06)))
	require.Equal(t, ua.StatusOK, res.StatusCode)
	h := res.OutputArguments[0]
	require.Equal(t, ua.StatusOK, callRaw(t, f.c, file, m("Write"), h, ua.MustVariant(body)).StatusCode)
	// Arguments of another type or shape do not close the file.
	requireInvalid(t, callRaw(t, f.c, file, m("CloseAndUpdate"), h, ua.MustVariant("x"), ua.MustVariant(ua.ByteArray{1})), good, typ, good)
	requireInvalid(t, callRaw(t, f.c, file, m("CloseAndUpdate"), h, ua.MustVariant(false), ua.MustVariant([][]uint8{{1, 1}, {1, 1}})), good, good, typ)
	// One operation for two sets (Table F.39).
	requireInvalid(t, callRaw(t, f.c, file, m("CloseAndUpdate"), h, ua.MustVariant(false), ua.MustVariant(ua.ByteArray{1})), good, good, rng)
}

// TestContractsOfModel: the arguments of the contracts (package fxmethod)
// are the InputArguments and OutputArguments of the declarations of the
// imported NodeSets.
func TestContractsOfModel(t *testing.T) {
	t.Parallel()
	srv := newServer(t)
	ns, err := fxserver.AddModel(srv, fxserver.ModelAC, fxserver.ModelCM)
	require.NoError(t, err)
	f := &cmFX{srv: srv, ns: ns, c: start(t, srv)}
	ctx := context.Background()
	index := func(uri string) uint16 {
		switch uri {
		case fxdataid.NamespaceURI:
			return f.ns.Data
		case fxacid.NamespaceURI:
			return f.ns.AC
		}
		require.Equal(t, fxcmid.NamespaceURI, uri)
		return f.ns.CM
	}
	for _, m := range []*uamethod.Method{
		fxmethod.AutomationComponentTypeEstablishConnections, fxmethod.AutomationComponentTypeCloseConnections,
		fxmethod.FunctionalEntityTypeVerify, fxmethod.FxAssetTypeVerifyAsset,
		fxmethod.ControlGroupTypeEstablishControl, fxmethod.ControlGroupTypeReleaseControl, fxmethod.ControlGroupTypeReassignControl,
		fxmethod.ConfigurationDataFolderTypeSetStoredVariables, fxmethod.ConfigurationDataFolderTypeClearStoredVariables,
		fxmethod.ConfigurationDataFolderTypeListStoredVariables,
		fxmethod.ConnectionManagerTypeEditConnectionConfigurationSets, fxmethod.ConnectionManagerTypeProcessConnectionConfigurationSets,
		fxmethod.ConnectionManagerConfigurationTypeCloseAndUpdate,
	} {
		t.Run(m.String(), func(t *testing.T) {
			br, err := f.c.Browse(ctx, &ua.BrowseRequest{NodesToBrowse: []*ua.BrowseDescription{{
				NodeID: m.NodeID(index(m.Namespace)), BrowseDirection: ua.BrowseDirectionForward,
				ReferenceTypeID: ua.NewNumericNodeID(0, id.HasProperty), ResultMask: uint32(ua.BrowseResultMaskAll),
			}}})
			require.NoError(t, err)
			require.Equal(t, ua.StatusOK, br.Results[0].StatusCode)
			got := map[string][]*ua.Argument{}
			for _, r := range br.Results[0].References {
				eos, ok := f.read(t, f.c, r.NodeID.NodeID).Value.Value().([]*ua.ExtensionObject)
				require.True(t, ok, r.BrowseName.Name)
				for _, eo := range eos {
					got[r.BrowseName.Name] = append(got[r.BrowseName.Name], eo.Value.(*ua.Argument))
				}
			}
			in, out := m.ArgumentsFor(index)
			for name, want := range map[string][]*ua.Argument{"InputArguments": in, "OutputArguments": out} {
				require.Len(t, got[name], len(want), name)
				for i, w := range want {
					g := got[name][i]
					assert.Equal(t, w.Name, g.Name)
					assert.True(t, w.DataType.Equal(g.DataType), "%s: %v, want %v", w.Name, g.DataType, w.DataType)
					assert.Equal(t, w.ValueRank, g.ValueRank, w.Name)
				}
			}
		})
	}
}
