// SPDX-License-Identifier: MIT

package fxserver_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/fxtest"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
	"github.com/otfabric/go-opcua/uafx/fxserver"
	"github.com/otfabric/go-opcua/uafx/fxstore"
	"github.com/otfabric/go-opcua/uafx/fxstore/storetest"
)

// The ConfigurationData folders of connections.xml.
const (
	motionCfgID  = fxtest.ConnMotionCfg
	axisCfgID    = fxtest.ConnAxisCfg
	axisGainID   = fxtest.ConnAxisGain
	nonVolatile  = uint32(ua.AccessLevelExTypeNonVolatile)
	storedPrefix = "ac/sv/"
)

// storeVars calls SetStoredVariables of the ConfigurationData folder.
func (f *fx) storeVars(t *testing.T, folder uint32, vars ...uint32) (ua.StatusCode, []ua.StatusCode, error) {
	t.Helper()
	return uafx.SetStoredVariables(context.Background(), f.c, f.id(folder), f.ids(vars...))
}

// clearVars calls ClearStoredVariables of the ConfigurationData folder.
func (f *fx) clearVars(t *testing.T, folder uint32, vars ...uint32) (ua.StatusCode, []ua.StatusCode, error) {
	t.Helper()
	return uafx.ClearStoredVariables(context.Background(), f.c, f.id(folder), f.ids(vars...))
}

func (f *fx) ids(ns ...uint32) []*ua.NodeID {
	out := make([]*ua.NodeID, len(ns))
	for i, n := range ns {
		out[i] = f.id(n)
	}
	return out
}

// listed returns ListStoredVariables of the folder as NodeId -> value.
func (f *fx) listed(t *testing.T, folder uint32) map[string]any {
	t.Helper()
	pairs, err := uafx.ListStoredVariables(context.Background(), f.c, f.id(folder))
	require.NoError(t, err)
	out := map[string]any{}
	for _, p := range pairs {
		out[p.Key.Node.String()] = p.Value.Value()
	}
	return out
}

func (f *fx) key(n uint32) string { return f.id(n).String() }

// storedKeys returns the stored Variable records of mem.
func storedKeys(t *testing.T, mem fxstore.Store) []string {
	t.Helper()
	st, err := mem.Load(context.Background())
	require.NoError(t, err)
	var out []string
	for k := range st {
		if strings.HasPrefix(k, storedPrefix) {
			out = append(out, k)
		}
	}
	return out
}

func setAttr(t *testing.T, srv *server.Server, n *ua.NodeID, a ua.AttributeID, v any) {
	t.Helper()
	require.NoError(t, srv.Node(n).SetAttribute(a, server.DataValueFromValue(v)))
}

// configRequest creates the endpoint name of Motion, persistent or not,
// with the ConfigurationData Gain = gain, and nothing else.
func (f *fx) configRequest(name string, persistent bool, gain float64) *uafx.EstablishConnectionsRequest {
	p := f.endpointParam(name)
	p.IsPersistent = persistent
	return &uafx.EstablishConnectionsRequest{CommandMask: uafx.CreateConnectionEndpointCmd | uafx.SetConfigurationDataCmd,
		ConnectionEndpointConfigurations: []*uafx.ConnectionEndpointConfiguration{{FunctionalEntityNode: f.id(motionID),
			ConnectionEndpoint: &uafx.ConnectionEndpointDefinition{Parameter: p},
			ConfigurationData:  []*uafx.NodeIDValuePair{{Key: &uafx.NodeIDArray{Node: f.id(gainID)}, Value: ua.MustVariant(gain)}}}}}
}

// TestStoredVariablesMethods: with a Store, every ConfigurationData folder
// has SetStoredVariables, ClearStoredVariables and ListStoredVariables
// (Part 81 §6.4.6.2), over the configuration Variables of its
// FunctionalEntity and SubFunctionalEntities, with the results of Tables
// 51 and 52 (§6.4.6.3 to §6.4.6.5).
func TestStoredVariablesMethods(t *testing.T) {
	t.Parallel()
	store := storetest.NewFaulty(&fxstore.MemoryStore{})
	f := newFX(t, fxserver.ConnectionOptions{Store: store})
	for _, folder := range []uint32{motionCfgID, axisCfgID} {
		for _, m := range []string{"SetStoredVariables", "ClearStoredVariables", "ListStoredVariables"} {
			require.NotNil(t, f.child(t, f.id(folder), m), "%s of %d", m, folder)
		}
	}
	setAttr(t, f.srv, f.id(fixedID), ua.AttributeIDAccessLevelEx, nonVolatile)

	sc, res, err := f.storeVars(t, motionCfgID, gainID, fixedID, setpointID, axisGainID, 9999)
	require.NoError(t, err)
	require.Equal(t, ua.StatusUncertain, sc)
	require.Equal(t, []ua.StatusCode{ua.StatusOK, ua.StatusBadNotSupported, ua.StatusBadInvalidArgument, ua.StatusOK, ua.StatusBadInvalidArgument}, res)
	require.Equal(t, map[string]any{f.key(gainID): 1.0, f.key(axisGainID): 0.5}, f.listed(t, motionCfgID))
	require.Equal(t, map[string]any{f.key(axisGainID): 0.5}, f.listed(t, axisCfgID), "the SubFunctionalEntity has its own")
	require.Equal(t, 2, f.conns.Persistence().StoredVariables)
	require.Len(t, storedKeys(t, store), 2)

	// The stored value is the value when it was stored.
	setValue(t, f.srv, f.id(gainID), 4.0)
	require.Equal(t, 1.0, f.listed(t, motionCfgID)[f.key(gainID)])
	sc, res, err = f.storeVars(t, motionCfgID, gainID, gainID)
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, sc)
	require.Equal(t, []ua.StatusCode{ua.StatusOK, ua.StatusOK}, res)
	require.Equal(t, 4.0, f.listed(t, motionCfgID)[f.key(gainID)])

	// Storing the same value again writes nothing.
	applies := store.Applies()
	sc, _, err = f.storeVars(t, motionCfgID, gainID)
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, sc)
	require.Equal(t, applies, store.Applies())

	// Of the parent FunctionalEntity: not a Variable of the Axis.
	sc, res, err = f.storeVars(t, axisCfgID, gainID)
	require.NoError(t, err)
	require.Equal(t, ua.StatusUncertain, sc)
	require.Equal(t, []ua.StatusCode{ua.StatusBadInvalidArgument}, res)

	// No Variables: nothing to do.
	sc, res, err = f.storeVars(t, motionCfgID)
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, sc)
	require.Empty(t, res)

	sc, res, err = f.clearVars(t, motionCfgID, gainID, tableID, fixedID, setpointID, gainID)
	require.NoError(t, err)
	require.Equal(t, ua.StatusUncertain, sc)
	require.Equal(t, []ua.StatusCode{ua.StatusOK, ua.StatusBadNotSupported, ua.StatusBadNotSupported, ua.StatusBadInvalidArgument, ua.StatusOK}, res)
	require.Equal(t, map[string]any{f.key(axisGainID): 0.5}, f.listed(t, motionCfgID))
	sc, res, err = f.clearVars(t, axisCfgID, axisGainID)
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, sc)
	require.Equal(t, []ua.StatusCode{ua.StatusOK}, res)
	require.Empty(t, f.listed(t, motionCfgID))
	require.Empty(t, storedKeys(t, store))
	sc, res, err = f.clearVars(t, axisCfgID)
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, sc)
	require.Empty(t, res)
}

// TestStoredVariablesWithoutStore: without a Store the server does not
// support storage, and the folders get none of its Methods (§6.4.6.2: all
// three or none).
func TestStoredVariablesWithoutStore(t *testing.T) {
	t.Parallel()
	f := newFX(t, fxserver.ConnectionOptions{})
	for _, m := range []string{"SetStoredVariables", "ClearStoredVariables", "ListStoredVariables"} {
		require.Nil(t, f.child(t, f.id(motionCfgID), m), m)
	}
	_, _, err := f.storeVars(t, motionCfgID, gainID)
	require.ErrorIs(t, err, uafx.ErrCall)
	require.Nil(t, f.conns.StoredNotApplied())
	_, err = uafx.ListStoredVariables(context.Background(), f.c, nil)
	require.ErrorIs(t, err, uafx.ErrCall)
}

// TestStoredVariablesRestart: the stored values are applied after a restart
// (Part 81 §6.4.6.3: "after a power cycle"), before a client connects;
// cleared and never stored Variables keep the value of the model.
func TestStoredVariablesRestart(t *testing.T) {
	t.Parallel()
	opts := fxserver.ConnectionOptions{Store: &fxstore.MemoryStore{}}
	f := newFX(t, opts)
	setValue(t, f.srv, f.id(gainID), 5.0)
	setValue(t, f.srv, f.id(tableID), []float64{4, 5})
	setValue(t, f.srv, f.id(axisGainID), 0.75)
	sc, _, err := f.storeVars(t, motionCfgID, gainID, tableID, axisGainID)
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, sc)
	sc, _, err = f.clearVars(t, motionCfgID, axisGainID)
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, sc)
	setValue(t, f.srv, f.id(gainID), 7.0) // not stored

	f = f.restart(t, opts)
	require.Equal(t, 5.0, f.value(t, gainID))
	require.Equal(t, []float64{4, 5}, f.value(t, tableID))
	require.Equal(t, 0.5, f.value(t, axisGainID), "cleared: the value of the model")
	require.Equal(t, map[string]any{f.key(gainID): 5.0, f.key(tableID): []float64{4, 5}}, f.listed(t, motionCfgID))
	st := f.conns.Persistence()
	require.Equal(t, 2, st.StoredVariables)
	require.Zero(t, st.StoredNotApplied)
}

// TestStoredVariablesNotApplied: a stored record the start cannot apply
// stays in the store and is counted: a namespace of it is missing, its
// Variable is not a configuration Variable, is NonVolatile, or has another
// type now. A record that does not decode is quarantined; it fences
// nothing and is discarded.
func TestStoredVariablesNotApplied(t *testing.T) {
	t.Parallel()
	mem := &fxstore.MemoryStore{}
	f := newFX(t, fxserver.ConnectionOptions{Store: mem})
	sc, _, err := f.storeVars(t, motionCfgID, axisGainID) // the store has its meta key
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, sc)
	nss := f.srv.Namespaces()
	ns := make([]string, len(nss))
	for i, n := range nss {
		ns[i] = n.Name()
	}
	late := append(append([]string{}, ns...), "urn:go-opcua:test:late")
	put := map[string][]byte{}
	add := func(namespaces []string, n *ua.NodeID, v any) string {
		k, b, err := fxserver.StoredRecord(namespaces, n, ua.MustVariant(v))
		require.NoError(t, err)
		put[k] = b
		return k
	}
	add(ns, f.id(setpointID), 1.0)   // not a configuration Variable
	gone := add(ns, f.id(9999), 1.0) // no such node
	add(ns, f.id(gainID), int32(3))  // another type
	add(ns, f.id(fixedID), 9.0)      // NonVolatile at the start
	lateID := ua.NewStringNodeID(uint16(len(ns)), "gone")
	lateVar := add(late, lateID, 1.0)                                               // a namespace that is missing
	lateValue := add(late, f.id(tableID), ua.NewStringNodeID(uint16(len(ns)), "x")) // in its value
	add(ns, f.id(axisGainID), 0.25)                                                 // applied
	corrupt := storedPrefix + strings.Repeat("ab", 16)
	put[corrupt] = []byte{1, 2, 3}
	f.stop(t)
	require.NoError(t, mem.Apply(context.Background(), fxstore.Batch{Puts: put}))

	prepare := func(srv *server.Server) (fxserver.Namespaces, uint16, error) {
		nss, idx, err := fxtest.PrepareConnections(srv)
		if err == nil {
			err = srv.Node(ua.NewNumericNodeID(idx, fixedID)).SetAttribute(ua.AttributeIDAccessLevelEx, server.DataValueFromValue(nonVolatile))
		}
		return nss, idx, err
	}
	f = newFXWith(t, prepare, fxserver.ConnectionOptions{Store: mem})
	st := f.conns.Persistence()
	require.Equal(t, 7, st.StoredVariables)
	require.Equal(t, 6, st.StoredNotApplied)
	require.Equal(t, 0.25, f.value(t, axisGainID))
	require.Equal(t, 1.0, f.value(t, gainID))
	require.Equal(t, 7.0, f.value(t, fixedID))
	require.Equal(t, map[string]any{f.key(axisGainID): 0.25}, f.listed(t, axisCfgID))
	require.Equal(t, map[string]any{f.key(axisGainID): 0.25, f.key(gainID): int32(3), f.key(fixedID): 9.0}, f.listed(t, motionCfgID),
		"not the records that do not map, nor those of other Variables")

	q := f.conns.Quarantined()
	require.Len(t, q, 1)
	require.True(t, q[0].StoredVariable)
	require.False(t, q[0].Fences)
	require.Equal(t, corrupt[len("ac/"):], q[0].ID)
	f.persistent(t, "P") // not fenced
	require.Error(t, f.conns.RetryRestore(context.Background(), q[0].ID), "it can only be discarded")
	require.NoError(t, f.conns.Discard(context.Background(), q[0].ID))
	require.Empty(t, f.conns.Quarantined())

	// A record whose value does not map is cleared by its Variable.
	sc, res, err := f.clearVars(t, motionCfgID, tableID)
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, sc, "%v", res)
	require.NotContains(t, storedKeys(t, mem), lateValue)

	// The others are known, and go when they are stored again (Gain, by P),
	// cleared or discarded.
	byID := func() map[string]fxserver.StoredVariable {
		m := map[string]fxserver.StoredVariable{}
		for _, v := range f.conns.StoredNotApplied() {
			m[v.ID] = v
		}
		return m
	}
	m := byID()
	require.Len(t, m, 4)
	require.Equal(t, 4, f.conns.Persistence().StoredNotApplied)
	gone, lateVar = strings.TrimPrefix(gone, "ac/"), strings.TrimPrefix(lateVar, "ac/")
	require.Equal(t, fxserver.StoredVariable{ID: gone, Variable: f.id(9999), NamespaceURI: ns[f.id(9999).Namespace()],
		Reason: "the Variable is not a configuration Variable of a FunctionalEntity"}, m[gone])
	require.Equal(t, fxserver.StoredVariable{ID: lateVar, Variable: lateID, NamespaceURI: "urn:go-opcua:test:late",
		Reason: "a namespace of the record is not in the server"}, m[lateVar])
	for _, id := range []string{gone, lateVar} {
		require.NoError(t, f.conns.Discard(context.Background(), id))
		require.NotContains(t, storedKeys(t, mem), "ac/"+id)
		require.ErrorIs(t, f.conns.Discard(context.Background(), id), fxserver.ErrQuarantine)
	}
	require.Len(t, byID(), 2)
	require.Equal(t, 2, f.conns.Persistence().StoredNotApplied)
}

// TestStoredVariablesValueWriter: the stored value of a Variable with a
// ValueWriter goes to ApplyStoredValue, and to the node without it; a value
// it refuses is not applied.
func TestStoredVariablesValueWriter(t *testing.T) {
	t.Parallel()
	opts := fxserver.ConnectionOptions{Store: &fxstore.MemoryStore{}}
	f := newFX(t, opts)
	setValue(t, f.srv, f.id(gainID), 5.0)
	setValue(t, f.srv, f.id(axisGainID), 0.75)
	sc, _, err := f.storeVars(t, motionCfgID, gainID, axisGainID)
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, sc)
	f.stop(t)

	prepare := func(srv *server.Server) (fxserver.Namespaces, uint16, error) {
		nss, idx, err := fxtest.PrepareConnections(srv)
		if err == nil {
			srv.Node(ua.NewNumericNodeID(idx, gainID)).SetValueWriter(func(context.Context, *server.ValueWrite) ua.StatusCode {
				t.Error("no session writes")
				return ua.StatusBadInternalError
			})
		}
		return nss, idx, err
	}
	f = newFXWith(t, prepare, opts)
	require.Equal(t, 5.0, f.value(t, gainID))
	f.stop(t)
	var got []any
	result := ua.StatusOK
	opts.ApplyStoredValue = func(n *ua.NodeID, v *ua.Variant) ua.StatusCode {
		got = append(got, n.String(), v.Value())
		return result
	}
	f = newFXWith(t, prepare, opts)
	require.Equal(t, []any{f.key(gainID), 5.0}, got, "not the one without a ValueWriter")
	require.Equal(t, 1.0, f.value(t, gainID), "what the application makes of it")
	require.Equal(t, 0.75, f.value(t, axisGainID))
	require.Empty(t, f.conns.StoredNotApplied())
	f.stop(t)
	result = ua.StatusBadDeviceFailure
	f = newFXWith(t, prepare, opts)
	na := f.conns.StoredNotApplied()
	require.Len(t, na, 1)
	require.Equal(t, "ApplyStoredValue: "+ua.StatusBadDeviceFailure.Error(), na[0].Reason)
	require.Equal(t, 1, f.conns.Persistence().StoredNotApplied)
}

// TestStoredVariablesValues: SetStoredVariables of a Variable without a
// value stores the null value, which a restart applies; a Variable whose
// value does not encode is Bad_NotSupported (Part 81 §6.4.6.3, Table 52).
func TestStoredVariablesValues(t *testing.T) {
	t.Parallel()
	mem := &fxstore.MemoryStore{}
	opts := fxserver.ConnectionOptions{Store: mem}
	f := newFX(t, opts)
	gain := f.srv.Node(f.id(axisGainID))
	require.NoError(t, gain.SetAttribute(ua.AttributeIDValue, &ua.DataValue{EncodingMask: ua.DataValueStatusCode, Status: ua.StatusBadWaitingForInitialData}))
	sc, res, err := f.storeVars(t, axisCfgID, axisGainID)
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, sc)
	require.Equal(t, []ua.StatusCode{ua.StatusOK}, res)
	require.Len(t, storedKeys(t, mem), 1)

	// A value nested deeper than the binary encoding allows.
	deep := ua.MustVariant(1.0)
	for range ua.MaxBinaryNestingDepth {
		deep = ua.MustVariant([]*ua.Variant{deep})
	}
	require.NoError(t, gain.SetAttribute(ua.AttributeIDValue, &ua.DataValue{EncodingMask: ua.DataValueValue, Value: deep}))
	sc, res, err = f.storeVars(t, axisCfgID, axisGainID)
	require.NoError(t, err)
	require.Equal(t, ua.StatusUncertain, sc)
	require.Equal(t, []ua.StatusCode{ua.StatusBadNotSupported}, res)

	f = f.restart(t, opts)
	require.Equal(t, 0, f.conns.Persistence().StoredNotApplied)
	require.Nil(t, f.value(t, axisGainID), "the null value that was stored")
}

// TestStoredVariablesWithoutNode: a configuration Variable the server
// holds no node of (one of a MapNamespace, which serves its values itself)
// is not stored and not cleared (Bad_NotSupported, Table 52), and a record
// of it is not applied at the start.
func TestStoredVariablesWithoutNode(t *testing.T) {
	t.Parallel()
	var ext *ua.NodeID
	prepare := func(srv *server.Server) (fxserver.Namespaces, uint16, error) {
		nss, idx, err := fxtest.PrepareConnections(srv)
		if err != nil {
			return nss, idx, err
		}
		m := server.NewMapNamespace(srv, "urn:go-opcua:test:map")
		m.Data["ext"] = 1.5
		ext = ua.NewStringNodeID(m.ID(), "ext")
		v := server.NewNode(ext, server.Attributes{
			ua.AttributeIDNodeClass:  server.DataValueFromValue(uint32(ua.NodeClassVariable)),
			ua.AttributeIDBrowseName: server.DataValueFromValue(&ua.QualifiedName{NamespaceIndex: m.ID(), Name: "ext"}),
		}, nil, nil)
		srv.Node(ua.NewNumericNodeID(idx, axisCfgID)).AddRef(v, id.Organizes, true)
		return nss, idx, nil
	}
	mem := &fxstore.MemoryStore{}
	opts := fxserver.ConnectionOptions{Store: mem}
	f := newFXWith(t, prepare, opts)
	folder := f.id(axisCfgID)
	for _, call := range []func(context.Context, *opcua.Client, *ua.NodeID, []*ua.NodeID) (ua.StatusCode, []ua.StatusCode, error){
		uafx.SetStoredVariables, uafx.ClearStoredVariables,
	} {
		sc, res, err := call(context.Background(), f.c, folder, []*ua.NodeID{ext})
		require.NoError(t, err)
		require.Equal(t, ua.StatusUncertain, sc)
		require.Equal(t, []ua.StatusCode{ua.StatusBadNotSupported}, res)
	}

	sc, _, err := f.storeVars(t, axisCfgID, axisGainID) // the store has its meta key
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, sc)
	nss := f.srv.Namespaces()
	ns := make([]string, len(nss))
	for i, n := range nss {
		ns[i] = n.Name()
	}
	k, b, err := fxserver.StoredRecord(ns, ext, ua.MustVariant(2.5))
	require.NoError(t, err)
	f.stop(t)
	require.NoError(t, mem.Apply(context.Background(), fxstore.Batch{Puts: map[string][]byte{k: b}}))

	f = newFXWith(t, prepare, opts)
	st := f.conns.Persistence()
	require.Equal(t, 2, st.StoredVariables)
	require.Equal(t, 1, st.StoredNotApplied)
	require.Equal(t, 0.5, f.value(t, axisGainID))
}

// readDenier denies the reads of one node.
type readDenier struct {
	server.DefaultAccessController
	deny atomic.Pointer[ua.NodeID]
}

func (a *readDenier) CheckRead(_ context.Context, _ *server.Session, n *ua.NodeID) ua.StatusCode {
	if d := a.deny.Load(); d != nil && d.Equal(n) {
		return ua.StatusBadUserAccessDenied
	}
	return ua.StatusOK
}

// TestStoredVariablesListAccess: ListStoredVariables leaves out a Variable
// the caller may not read (library interpretation), so that it does not
// learn the value.
func TestStoredVariablesListAccess(t *testing.T) {
	t.Parallel()
	ac := &readDenier{}
	f := newFX(t, fxserver.ConnectionOptions{Store: &fxstore.MemoryStore{}}, server.WithAccessController(ac))
	sc, _, err := f.storeVars(t, motionCfgID, gainID, axisGainID)
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, sc)
	ac.deny.Store(f.id(gainID))
	require.Equal(t, map[string]any{f.key(axisGainID): 0.5}, f.listed(t, motionCfgID))
}

// TestStoredVariablesFaults: one Apply per call; a write that does not
// commit (failed, fenced, over the Limits) changes nothing and is
// Bad_ResourceUnavailable, per Variable for SetStoredVariables (Table 52);
// one with an unknown outcome is Bad_InternalError and undone once the
// store is settled (decision C3-D13).
func TestStoredVariablesFaults(t *testing.T) {
	t.Parallel()
	store := storetest.NewFaulty(&fxstore.MemoryStore{})
	f := newFX(t, fxserver.ConnectionOptions{Store: store})
	sc, _, err := f.storeVars(t, motionCfgID, axisGainID)
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, sc)
	before := f.listed(t, motionCfgID)
	setValue(t, f.srv, f.id(axisGainID), 0.9)

	for _, fault := range []storetest.Fault{storetest.FailNotCommitted, storetest.FailLost, storetest.FailApplied} {
		for _, op := range []string{"set", "clear"} {
			if fault != storetest.FailNotCommitted {
				store.FailLoadsWith(storetest.ErrInjected) // the fence holds
			}
			store.FailApply(fault)
			var err error
			var sc ua.StatusCode
			var res []ua.StatusCode
			if op == "set" {
				sc, res, err = f.storeVars(t, motionCfgID, gainID, axisGainID)
			} else {
				_, _, err = f.clearVars(t, motionCfgID, axisGainID)
			}
			switch {
			case fault != storetest.FailNotCommitted:
				// Unknown: undone once settled (decision C3-D13).
				require.Equal(t, ua.StatusBadInternalError, statusOf(t, err), "%v %s", fault, op)
			case op == "set":
				// Not committed: "not enough resources" (Table 52).
				require.NoError(t, err)
				require.Equal(t, ua.StatusUncertain, sc)
				require.Equal(t, []ua.StatusCode{ua.StatusBadResourceUnavailable, ua.StatusBadResourceUnavailable}, res)
			default:
				require.Equal(t, ua.StatusBadResourceUnavailable, statusOf(t, err), "%v %s", fault, op)
			}
			if fault != storetest.FailNotCommitted {
				require.True(t, f.conns.Persistence().Store.Fenced)
				// Fenced: refused, nothing written.
				sc, res, err = f.storeVars(t, motionCfgID, gainID)
				require.NoError(t, err)
				require.Equal(t, ua.StatusUncertain, sc)
				require.Equal(t, []ua.StatusCode{ua.StatusBadResourceUnavailable}, res)
				_, _, err = f.clearVars(t, motionCfgID, axisGainID)
				require.Equal(t, ua.StatusBadResourceUnavailable, statusOf(t, err))
				store.FailLoadsWith(nil)
				require.Eventually(t, func() bool { return !f.conns.Persistence().Store.Fenced }, 5*time.Second, 10*time.Millisecond)
			}
			require.Equal(t, before, f.listed(t, motionCfgID), "%v %s: nothing changed", fault, op)
			require.Len(t, storedKeys(t, store), 1, "%v %s", fault, op)
		}
	}

	// Over the Limits: per Variable.
	f.stop(t)
	ls := &limitStore{Store: &fxstore.MemoryStore{}, prefix: storedPrefix}
	f = newFX(t, fxserver.ConnectionOptions{Store: ls})
	ls.refuse.Store(true)
	sc, res, err := f.storeVars(t, motionCfgID, gainID, setpointID, axisGainID)
	require.NoError(t, err)
	require.Equal(t, ua.StatusUncertain, sc)
	require.Equal(t, []ua.StatusCode{ua.StatusBadResourceUnavailable, ua.StatusBadInvalidArgument, ua.StatusBadResourceUnavailable}, res)
	require.Empty(t, f.listed(t, motionCfgID))
	require.False(t, f.conns.Persistence().Store.Fenced)

	// A stored value that does not encode: Bad_InternalError.
	f.stop(t)
	f = newFX(t, fxserver.WithFailListEncode(fxserver.ConnectionOptions{Store: &fxstore.MemoryStore{}}, errors.New("injected")))
	sc, _, err = f.storeVars(t, motionCfgID, gainID)
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, sc)
	_, err = uafx.ListStoredVariables(context.Background(), f.c, f.id(motionCfgID))
	require.Equal(t, ua.StatusBadInternalError, statusOf(t, err))
}

// TestStoredVariablesClosed: after Close nothing writes the store: the
// storing Methods are Bad_InvalidState; ListStoredVariables still lists.
func TestStoredVariablesClosed(t *testing.T) {
	t.Parallel()
	f := newFX(t, fxserver.ConnectionOptions{Store: &fxstore.MemoryStore{}})
	sc, _, err := f.storeVars(t, motionCfgID, gainID)
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, sc)
	require.NoError(t, f.conns.Close())
	_, _, err = f.storeVars(t, motionCfgID, gainID)
	require.Equal(t, ua.StatusBadInvalidState, statusOf(t, err))
	_, _, err = f.clearVars(t, motionCfgID, gainID)
	require.Equal(t, ua.StatusBadInvalidState, statusOf(t, err))
	require.Len(t, f.listed(t, motionCfgID), 1)
}

// TestStoredVariablesInstanceMethods: a folder that has the Methods already
// keeps them and gets their Arguments; a NodeId the server needs for one is
// taken: EnableConnections fails.
func TestStoredVariablesInstanceMethods(t *testing.T) {
	t.Parallel()
	method := func(srv *server.Server, idx uint16, n *ua.NodeID, name string, parent bool) {
		m := server.NewNode(n, server.Attributes{
			ua.AttributeIDNodeClass:      server.DataValueFromValue(uint32(ua.NodeClassMethod)),
			ua.AttributeIDBrowseName:     server.DataValueFromValue(&ua.QualifiedName{NamespaceIndex: uint16(index(srv, "http://opcfoundation.org/UA/FX/AC/")), Name: name}),
			ua.AttributeIDExecutable:     server.DataValueFromValue(true),
			ua.AttributeIDUserExecutable: server.DataValueFromValue(true),
		}, []*ua.ReferenceDescription{}, nil)
		ns, err := srv.Namespace(int(idx))
		if err != nil {
			panic(err)
		}
		ns.AddNode(m)
		if parent {
			srv.Node(ua.NewNumericNodeID(idx, motionCfgID)).AddRef(m, server.RefTypeIDHasComponent, true)
		}
	}
	own := func(srv *server.Server) (fxserver.Namespaces, uint16, error) {
		nss, idx, err := fxtest.PrepareConnections(srv)
		if err == nil {
			method(srv, idx, ua.NewStringNodeID(idx, "own.Set"), "SetStoredVariables", true)
		}
		return nss, idx, err
	}
	f := newFXWith(t, own, fxserver.ConnectionOptions{Store: &fxstore.MemoryStore{}})
	set := f.child(t, f.id(motionCfgID), "SetStoredVariables")
	require.Equal(t, ua.NewStringNodeID(f.test, "own.Set"), set)
	require.NotNil(t, f.child(t, set, "InputArguments"))
	sc, _, err := f.storeVars(t, motionCfgID, gainID)
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, sc)

	taken := func(srv *server.Server) (fxserver.Namespaces, uint16, error) {
		nss, idx, err := fxtest.PrepareConnections(srv)
		if err == nil {
			cfg := ua.NewNumericNodeID(idx, motionCfgID)
			method(srv, idx, ua.NewStringNodeID(idx, "uafx-sv:"+cfg.String()+".ClearStoredVariables"), "Other", false)
		}
		return nss, idx, err
	}
	srv := newServer(t, testutil.AdminRoles(), server.WithPubSub(nil))
	ns, _, err := taken(srv)
	require.NoError(t, err)
	_, err = fxserver.EnableConnections(srv, ns, fxserver.ConnectionOptions{Store: &fxstore.MemoryStore{}})
	require.ErrorIs(t, err, fxserver.ErrConnections)
}

// TestStoredConfigurationData: SetConfigurationDataCmd stores the Variables
// it writes for a persistent endpoint, but the NonVolatile ones (Part 81
// §6.2.4.3.7), not for a non-persistent one; the values come back after a
// restart, before the endpoint communicates again.
func TestStoredConfigurationData(t *testing.T) {
	t.Parallel()
	opts := fxserver.ConnectionOptions{Store: &fxstore.MemoryStore{}}
	f := newFX(t, opts)
	setAttr(t, f.srv, f.id(tableID), ua.AttributeIDAccessLevelEx, nonVolatile)

	// Not persistent: nothing is stored.
	r := f.configRequest("N", false, 0.1)
	res := f.establish(t, r)
	require.Equal(t, ua.StatusOK, res.Status, "%+v", res.ConnectionEndpointConfigurationResults[0])
	require.Empty(t, f.listed(t, motionCfgID))

	r = f.persistentRequest("P")
	r.ConnectionEndpointConfigurations[0].ConfigurationData = append(r.ConnectionEndpointConfigurations[0].ConfigurationData,
		&uafx.NodeIDValuePair{Key: &uafx.NodeIDArray{Node: f.id(tableID), ArrayIndex: []uint32{0}}, Value: ua.MustVariant(8.0)},
		&uafx.NodeIDValuePair{Key: &uafx.NodeIDArray{Node: f.id(axisGainID)}, Value: ua.MustVariant(0.2)},
		&uafx.NodeIDValuePair{Key: &uafx.NodeIDArray{Node: f.id(gainID)}, Value: ua.MustVariant(2.75)})
	res = f.establish(t, r)
	require.Equal(t, ua.StatusOK, res.Status, "%+v", res.ConnectionEndpointConfigurationResults[0])
	ep := res.ConnectionEndpointConfigurationResults[0].ConnectionEndpointID
	f.waitStatus(t, ep, uafx.ConnectionEndpointOperational)
	require.Equal(t, map[string]any{f.key(gainID): 2.75, f.key(axisGainID): 0.2}, f.listed(t, motionCfgID), "the last value; Table is NonVolatile")

	// The ConfigurationData of the restored endpoint: stored again.
	f = f.restart(t, opts)
	require.Equal(t, 2.75, f.value(t, gainID))
	require.Equal(t, 0.2, f.value(t, axisGainID))
	f.waitStatus(t, ep, uafx.ConnectionEndpointOperational)
	res = f.establish(t, &uafx.EstablishConnectionsRequest{CommandMask: uafx.SetConfigurationDataCmd,
		ConnectionEndpointConfigurations: []*uafx.ConnectionEndpointConfiguration{{FunctionalEntityNode: f.id(motionID),
			ConnectionEndpoint: &uafx.ConnectionEndpointDefinition{Node: ep},
			ConfigurationData:  []*uafx.NodeIDValuePair{{Key: &uafx.NodeIDArray{Node: f.id(gainID)}, Value: ua.MustVariant(3.5)}}}}})
	require.Equal(t, ua.StatusOK, res.Status, "%+v", res.ConnectionEndpointConfigurationResults[0])
	require.Equal(t, 3.5, f.listed(t, motionCfgID)[f.key(gainID)])
	f = f.restart(t, opts)
	require.Equal(t, 3.5, f.value(t, gainID))

	// Only NonVolatile Variables: nothing to store.
	res = f.establish(t, &uafx.EstablishConnectionsRequest{CommandMask: uafx.SetConfigurationDataCmd,
		ConnectionEndpointConfigurations: []*uafx.ConnectionEndpointConfiguration{{FunctionalEntityNode: f.id(motionID),
			ConnectionEndpoint: &uafx.ConnectionEndpointDefinition{Node: ep},
			ConfigurationData:  []*uafx.NodeIDValuePair{{Key: &uafx.NodeIDArray{Node: f.id(tableID), ArrayIndex: []uint32{1}}, Value: ua.MustVariant(6.0)}}}}})
	require.Equal(t, ua.StatusOK, res.Status, "%+v", res.ConnectionEndpointConfigurationResults[0])
	setAttr(t, f.srv, f.id(tableID), ua.AttributeIDAccessLevelEx, nonVolatile)
	res = f.establish(t, &uafx.EstablishConnectionsRequest{CommandMask: uafx.SetConfigurationDataCmd,
		ConnectionEndpointConfigurations: []*uafx.ConnectionEndpointConfiguration{{FunctionalEntityNode: f.id(motionID),
			ConnectionEndpoint: &uafx.ConnectionEndpointDefinition{Node: ep},
			ConfigurationData:  []*uafx.NodeIDValuePair{{Key: &uafx.NodeIDArray{Node: f.id(tableID), ArrayIndex: []uint32{1}}, Value: ua.MustVariant(5.0)}}}}})
	require.Equal(t, ua.StatusOK, res.Status, "%+v", res.ConnectionEndpointConfigurationResults[0])
	require.Equal(t, []float64{1, 5, 3}, f.value(t, tableID))
	require.Equal(t, []float64{1, 6, 3}, f.listed(t, motionCfgID)[f.key(tableID)], "stored while it was not NonVolatile, not stored again")
}

// TestStoredConfigurationDataFaults: a SetStoredVariables of
// SetConfigurationDataCmd that fails fails the command, in the
// ConfigurationDataResult of each Variable it stores
// (Bad_ResourceUnavailable when not committed, Bad_InternalError when the
// outcome is unknown, decision C3-D13), and the call is aborted: the
// endpoint is not created, the written values stay (Table 21). Stored
// values stay when a later command fails.
func TestStoredConfigurationDataFaults(t *testing.T) {
	t.Parallel()
	store := storetest.NewFaulty(&fxstore.MemoryStore{})
	f := newFX(t, fxserver.ConnectionOptions{Store: store})
	r := f.persistentRequest("P")
	r.ConnectionEndpointConfigurations[0].ConfigurationData = append(r.ConnectionEndpointConfigurations[0].ConfigurationData,
		&uafx.NodeIDValuePair{Key: &uafx.NodeIDArray{Node: f.id(gainID)}, Value: ua.MustVariant(2.25)})

	store.FailApply(storetest.FailNotCommitted)
	res := f.establish(t, r)
	require.Equal(t, ua.StatusUncertain, res.Status)
	er := res.ConnectionEndpointConfigurationResults[0]
	require.Equal(t, []ua.StatusCode{ua.StatusBadResourceUnavailable, ua.StatusBadResourceUnavailable}, er.ConfigurationDataResult)
	require.Equal(t, ua.StatusBadNothingToDo, er.CommunicationLinksResult)
	require.Nil(t, f.endpointNamed("P"))
	require.Equal(t, 2.25, f.value(t, gainID), "the written value stays")
	require.Empty(t, f.listed(t, motionCfgID))

	// The commit point fails after the Variables were stored: they stay.
	store.FailApply(storetest.Fault(0), storetest.FailNotCommitted)
	res = f.establish(t, r)
	require.Equal(t, ua.StatusUncertain, res.Status)
	require.Equal(t, ua.StatusBadResourceUnavailable, res.ConnectionEndpointConfigurationResults[0].ConnectionEndpointResult)
	require.Nil(t, f.endpointNamed("P"))
	require.Equal(t, map[string]any{f.key(gainID): 2.25}, f.listed(t, motionCfgID))

	// Unknown: Bad_InternalError, undone once the store is settled.
	r.ConnectionEndpointConfigurations[0].ConfigurationData[1].Value = ua.MustVariant(2.0)
	store.FailLoadsWith(storetest.ErrInjected)
	store.FailApply(storetest.FailApplied)
	res = f.establish(t, r)
	require.Equal(t, ua.StatusUncertain, res.Status)
	require.Equal(t, []ua.StatusCode{ua.StatusBadInternalError, ua.StatusBadInternalError}, res.ConnectionEndpointConfigurationResults[0].ConfigurationDataResult)
	require.Nil(t, f.endpointNamed("P"))
	require.True(t, f.conns.Persistence().Store.Fenced)
	store.FailLoadsWith(nil)
	require.Eventually(t, func() bool { return !f.conns.Persistence().Store.Fenced }, 5*time.Second, 10*time.Millisecond)
	require.Equal(t, map[string]any{f.key(gainID): 2.25}, f.listed(t, motionCfgID))
}

// TestStoredVariablesConcurrent: SetStoredVariables, ClearStoredVariables,
// ListStoredVariables and EstablishConnections with ConfigurationData of
// persistent endpoints run at once; afterwards the records, the list and a
// restart agree.
func TestStoredVariablesConcurrent(t *testing.T) {
	t.Parallel()
	mem := &fxstore.MemoryStore{}
	opts := fxserver.ConnectionOptions{Store: mem}
	f := newFX(t, opts)
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for g := range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 10 {
				var err error
				switch (g + i) % 3 {
				case 0:
					_, _, err = f.storeVars(t, motionCfgID, gainID, axisGainID)
				case 1:
					_, _, err = f.clearVars(t, axisCfgID, axisGainID)
				default:
					_, err = uafx.ListStoredVariables(context.Background(), f.c, f.id(motionCfgID))
				}
				if err != nil {
					errs <- err
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range 3 {
			res, err := uafx.EstablishConnections(context.Background(), f.c, f.id(ctlID), f.configRequest(fmt.Sprintf("C%d", i), true, 2.5))
			if err == nil && res.Status != ua.StatusOK {
				err = errors.New("establish: " + res.Status.Error())
			}
			if err != nil {
				errs <- err
			}
		}
	}()
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	listed := f.listed(t, motionCfgID)
	require.Len(t, storedKeys(t, mem), len(listed))
	require.Equal(t, len(listed), f.conns.Persistence().StoredVariables)
	require.Equal(t, 2.5, listed[f.key(gainID)], "the value of the ConfigurationData of the calls or stored after them")
	f = f.restart(t, opts)
	assert.Equal(t, listed, f.listed(t, motionCfgID))
	assert.Equal(t, 3, f.conns.Persistence().Records)
}
