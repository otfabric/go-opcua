// SPDX-License-Identifier: MIT

package fxserver_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/di/diid"
	"github.com/otfabric/go-opcua/di/dimethod"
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

// TestLockArgumentResults: the Methods of the Locks of a ControlGroup and of
// a ConnectionConfigurationSet (OPC 10000-100 §7.5 to §7.8) over the wire:
// the arguments of their contracts, at the Method of the Object and at the
// declaration.
func TestLockArgumentResults(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	check := func(c *opcua.Client, di uint16, lock *ua.NodeID, method func(m *uamethod.Method) *ua.NodeID) {
		t.Helper()
		init := dimethod.LockingServicesTypeInitLock
		for _, m := range []*ua.NodeID{method(init), init.NodeID(di)} {
			requireInvalid(t, callRaw(t, c, lock, m, ua.MustVariant(int32(1))), ua.StatusBadTypeMismatch)
			requireInvalid(t, callRaw(t, c, lock, m, ua.MustVariant([]string{"x"})), ua.StatusBadTypeMismatch)
			require.Equal(t, ua.StatusBadArgumentsMissing, callRaw(t, c, lock, m).StatusCode)
		}
		for _, m := range []*uamethod.Method{dimethod.LockingServicesTypeRenewLock, dimethod.LockingServicesTypeExitLock, dimethod.LockingServicesTypeBreakLock} {
			require.Equal(t, ua.StatusBadTooManyArguments, callRaw(t, c, lock, method(m), ua.MustVariant("x")).StatusCode, m.Name)
		}
	}

	f := newControlFX(t, fxserver.ConnectionOptions{})
	a := f.client(t, appA)
	lock := f.id(controlID + blockLock)
	method := func(m *uamethod.Method) *ua.NodeID {
		return f.id(controlID + blockLock + map[string]uint32{
			"InitLock": lockInit, "RenewLock": lockRenew, "ExitLock": lockExit, "BreakLock": lockBreak,
		}[m.Name])
	}
	check(a, f.ns.DI, lock, method)
	renewed, err := dimethod.CallLockingServicesTypeRenewLock(ctx, a, lock, method(dimethod.LockingServicesTypeRenewLock))
	require.NoError(t, err)
	require.Equal(t, &dimethod.LockingServicesTypeRenewLockOutput{RenewLockStatus: -1}, renewed, "E_NotLocked")
	for _, in := range []*ua.Variant{{}, ua.MustVariant("parameterization")} {
		res := callRaw(t, a, lock, method(dimethod.LockingServicesTypeInitLock), in)
		require.Equal(t, ua.StatusOK, res.StatusCode, "an empty Variant is the null Context")
		var out dimethod.LockingServicesTypeInitLockOutput
		require.NoError(t, out.Unpack(res.OutputArguments))
		require.Zero(t, out.InitLockStatus)
		exit, err := dimethod.CallLockingServicesTypeExitLock(ctx, a, lock, method(dimethod.LockingServicesTypeExitLock))
		require.NoError(t, err)
		require.Zero(t, exit.ExitLockStatus)
	}

	cm := newCMFX(t, fxserver.ConnectionManagerOptions{Editable: true})
	check(cm.c, cm.ns.DI, cm.node(".Lock"), func(m *uamethod.Method) *ua.NodeID { return cm.node(".Lock." + m.Name) })
	// A set not in edit is locked to the ConnectionManager (Part 81 §6.8.2).
	_, err = dimethod.CallLockingServicesTypeRenewLock(ctx, cm.c, cm.node(".Lock"), cm.node(".Lock.RenewLock"))
	require.ErrorIs(t, err, ua.StatusBadUserAccessDenied)
}

// TestLogArgumentResults: the inputArgumentResults of GetRecords (OPC
// 10000-26 §5.3, Table 3).
func TestLogArgumentResults(t *testing.T) {
	t.Parallel()
	good, rng, typ := ua.StatusOK, ua.StatusBadOutOfRange, ua.StatusBadTypeMismatch
	f := newCMFX(t, fxserver.ConnectionManagerOptions{Log: &fxserver.LogOptions{}})
	log, err := uafx.ConnectionManagerLog(context.Background(), f.c)
	require.NoError(t, err)
	m := uamethod.LogObjectTypeGetRecords.NodeID(0)
	t0 := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	args := func(mod func(in *uamethod.LogObjectTypeGetRecordsInput)) []*ua.Variant {
		in := uamethod.LogObjectTypeGetRecordsInput{StartTime: t0, EndTime: t0.Add(time.Hour), MinimumSeverity: 1}
		mod(&in)
		return in.Pack()
	}
	for name, c := range map[string]struct {
		mod  func(in *uamethod.LogObjectTypeGetRecordsInput)
		want []ua.StatusCode
	}{
		"EndTime":    {func(in *uamethod.LogObjectTypeGetRecordsInput) { in.EndTime = t0.Add(-1) }, []ua.StatusCode{good, rng, good, good, good, good}},
		"severity 0": {func(in *uamethod.LogObjectTypeGetRecordsInput) { in.MinimumSeverity = 0 }, []ua.StatusCode{good, good, good, rng, good, good}},
		"both": {func(in *uamethod.LogObjectTypeGetRecordsInput) {
			in.EndTime, in.MinimumSeverity = t0.Add(-time.Hour), 1001
		}, []ua.StatusCode{good, rng, good, rng, good, good}},
		"severity 900": {func(in *uamethod.LogObjectTypeGetRecordsInput) { in.MinimumSeverity = 900 }, nil},
	} {
		t.Run(name, func(t *testing.T) {
			res := callRaw(t, f.c, log, m, args(c.mod)...)
			if c.want == nil {
				require.Equal(t, ua.StatusOK, res.StatusCode)
				return
			}
			requireInvalid(t, res, c.want...)
		})
	}
	bad := args(func(*uamethod.LogObjectTypeGetRecordsInput) {})
	bad[1], bad[5] = ua.MustVariant("x"), ua.MustVariant([][]byte{{1}})
	requireInvalid(t, callRaw(t, f.c, log, m, bad...), good, typ, good, good, good, typ)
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

// TestContractsOfModel: the arguments of the contracts (packages fxmethod
// and dimethod) are the InputArguments and OutputArguments of the declarations of the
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
		case diid.NamespaceURI:
			return f.ns.DI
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
		dimethod.LockingServicesTypeInitLock, dimethod.LockingServicesTypeRenewLock, dimethod.LockingServicesTypeExitLock,
		dimethod.LockingServicesTypeBreakLock,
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
