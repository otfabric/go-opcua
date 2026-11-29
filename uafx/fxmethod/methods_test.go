// SPDX-License-Identifier: MIT

package fxmethod_test

import (
	"context"
	"reflect"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx/fxacid"
	"github.com/otfabric/go-opcua/uafx/fxcmid"
	"github.com/otfabric/go-opcua/uafx/fxdataid"
	"github.com/otfabric/go-opcua/uafx/fxmethod"
	"github.com/otfabric/go-opcua/uamethod"
)

type args interface {
	Pack() []*ua.Variant
	Unpack([]*ua.Variant) error
}

// filled returns the arguments of the contracts with a value other than
// the zero value in every field.
func filled() []args {
	n := ua.NewNumericNodeID(5, 1000)
	ns := []*ua.NodeID{n, ua.NewStringNodeID(5, "b")}
	scs := []ua.StatusCode{ua.StatusOK, ua.StatusBadNodeIDUnknown}
	eo := func(i uint32) []*ua.ExtensionObject {
		return []*ua.ExtensionObject{{EncodingMask: ua.ExtensionObjectBinary, TypeID: ua.NewExpandedNodeID(ua.NewNumericNodeID(2, i), "", 0), Value: []byte{1, 2}}}
	}
	return []args{
		&fxmethod.AutomationComponentTypeEstablishConnectionsInput{
			CommandMask: 0x1ff, AssetVerifications: eo(1), ConnectionEndpointConfigurations: eo(2),
			ReserveCommunicationIDs: eo(3), CommunicationConfigurations: eo(4),
		},
		&fxmethod.AutomationComponentTypeEstablishConnectionsOutput{
			AssetVerificationResults: eo(1), ConnectionEndpointConfigurationResults: eo(2),
			ReserveCommunicationIDsResults: eo(3), CommunicationConfigurationResults: eo(4),
		},
		&fxmethod.AutomationComponentTypeCloseConnectionsInput{ConnectionEndpoints: ns, Remove: true},
		&fxmethod.AutomationComponentTypeCloseConnectionsOutput{Results: scs},
		&fxmethod.FunctionalEntityTypeVerifyInput{ExpectedVerificationVariables: eo(1)},
		&fxmethod.FunctionalEntityTypeVerifyOutput{VerificationResult: 2, VerificationVariablesErrors: scs},
		&fxmethod.FxAssetTypeVerifyAssetInput{
			VerificationMode:                        1,
			ExpectedVerificationVariables:           []*ua.KeyValuePair{{Key: &ua.QualifiedName{Name: "Manufacturer"}, Value: ua.MustVariant("otfabric")}},
			ExpectedAdditionalVerificationVariables: eo(1),
		},
		&fxmethod.FxAssetTypeVerifyAssetOutput{VerificationResult: 3, VerificationVariablesErrors: scs, VerificationAdditionalVariablesErrors: scs},
		&fxmethod.ControlGroupTypeEstablishControlInput{LockContext: "urn:app"},
		&fxmethod.ControlGroupTypeEstablishControlOutput{LockStatus: -1},
		&fxmethod.ControlGroupTypeReassignControlInput{LockContext: "urn:app"},
		&fxmethod.ControlGroupTypeReassignControlOutput{LockStatus: -2},
		&fxmethod.ConfigurationDataFolderTypeSetStoredVariablesInput{VariablesToStore: ns},
		&fxmethod.ConfigurationDataFolderTypeSetStoredVariablesOutput{Results: scs},
		&fxmethod.ConfigurationDataFolderTypeClearStoredVariablesInput{VariablesToClear: ns},
		&fxmethod.ConfigurationDataFolderTypeClearStoredVariablesOutput{Results: scs},
		&fxmethod.ConfigurationDataFolderTypeListStoredVariablesOutput{StoredVariables: eo(1)},
		&fxmethod.ConnectionManagerTypeEditConnectionConfigurationSetsInput{Action: 1, ConnectionConfigurationSets: ns},
		&fxmethod.ConnectionManagerTypeEditConnectionConfigurationSetsOutput{Results: scs},
		&fxmethod.ConnectionManagerTypeProcessConnectionConfigurationSetsInput{Action: 2, ConnectionConfigurationSets: ns},
		&fxmethod.ConnectionManagerTypeProcessConnectionConfigurationSetsOutput{Results: scs},
		&fxmethod.ConnectionManagerConfigurationTypeCloseAndUpdateInput{FileHandle: 7, RequireCompleteUpdate: true, Operations: ua.ByteArray{1, 2}},
		&fxmethod.ConnectionManagerConfigurationTypeCloseAndUpdateOutput{ChangesApplied: true, OperationResults: scs, ConfigurationObjects: ns},
	}
}

func fresh(a args) args { return reflect.New(reflect.TypeOf(a).Elem()).Interface().(args) }

func TestPackUnpackRoundTrip(t *testing.T) {
	for _, a := range filled() {
		t.Run(reflect.TypeOf(a).Elem().Name(), func(t *testing.T) {
			got := fresh(a)
			require.NoError(t, got.Unpack(a.Pack()))
			require.Equal(t, a, got)
			// The zero value round-trips too: a nil array is the null
			// array.
			require.NoError(t, fresh(a).Unpack(fresh(a).Pack()))
			// As they come over the wire.
			for i, v := range a.Pack() {
				b, err := ua.Encode(v)
				require.NoError(t, err)
				var w ua.Variant
				_, err = ua.Decode(b, &w)
				require.NoError(t, err)
				require.Equal(t, v.Type(), w.Type(), "argument %d", i)
				require.Equal(t, v.IsArray(), w.IsArray(), "argument %d", i)
			}
		})
	}
}

func TestUnpackErrors(t *testing.T) {
	for _, a := range filled() {
		t.Run(reflect.TypeOf(a).Elem().Name(), func(t *testing.T) {
			vs := a.Pack()
			got := fresh(a)
			err := got.Unpack(vs[:len(vs)-1])
			require.ErrorIs(t, err, ua.StatusBadArgumentsMissing)
			require.Equal(t, ua.StatusBadArgumentsMissing, uamethod.StatusOf(err))
			require.ErrorIs(t, got.Unpack(append(vs, ua.MustVariant(int32(1)))), ua.StatusBadTooManyArguments)
			for i := range vs {
				mismatch := func(v *ua.Variant, what string) {
					t.Helper()
					bad := a.Pack()
					bad[i] = v
					err := got.Unpack(bad)
					require.ErrorIs(t, err, ua.StatusBadTypeMismatch, "argument %d: %s", i, what)
					var ae *uamethod.ArgumentError
					require.ErrorAs(t, err, &ae)
					require.Equal(t, i, ae.Index)
					require.Equal(t, fresh(a), got, "unchanged on error")
				}
				other := ua.MustVariant(1.5)
				mismatch(other, "another built-in type")
				mismatch(nil, "the null Variant is of no type")
				// The other ValueRank: a scalar for an array, an array for a
				// scalar.
				elem := reflect.ValueOf(vs[i].Value())
				if !vs[i].IsArray() {
					arr := reflect.MakeSlice(reflect.SliceOf(elem.Type()), 1, 1)
					arr.Index(0).Set(elem)
					mismatch(ua.MustVariant(arr.Interface()), "an array")
				} else {
					mismatch(ua.MustVariant(elem.Index(0).Interface()), "a scalar")
				}
			}
		})
	}
}

// ByteString for the array of Byte that Operations is (OPC 10000-4
// §5.12.2.4, Table 62), in a call only.
func TestOperationsByteString(t *testing.T) {
	var in fxmethod.ConnectionManagerConfigurationTypeCloseAndUpdateInput
	require.NoError(t, in.Unpack([]*ua.Variant{ua.MustVariant(uint32(1)), ua.MustVariant(true), ua.MustVariant([]byte{1, 2})}))
	require.Equal(t, ua.ByteArray{1, 2}, in.Operations)
}

// TestNullArguments: an empty Variant is the null array or String (OPC
// 10000-6 §5.1.9), and stays the wrong type of a number, a Boolean and an
// enumeration.
func TestNullArguments(t *testing.T) {
	empty := func(n int) []*ua.Variant {
		out := make([]*ua.Variant, n)
		for i := range out {
			out[i] = &ua.Variant{}
		}
		return out
	}
	est := fxmethod.AutomationComponentTypeEstablishConnections
	var in fxmethod.AutomationComponentTypeEstablishConnectionsInput
	vs := empty(5)
	require.ErrorIs(t, in.Unpack(est.NullArguments(false, vs)), ua.StatusBadTypeMismatch)
	vs[0] = ua.MustVariant(uint32(1))
	require.NoError(t, in.Unpack(est.NullArguments(false, vs)))
	require.Equal(t, fxmethod.AutomationComponentTypeEstablishConnectionsInput{CommandMask: 1}, in)
	require.Equal(t, &ua.Variant{}, vs[1], "args is not changed")

	var lock fxmethod.ControlGroupTypeReassignControlInput
	require.NoError(t, lock.Unpack(fxmethod.ControlGroupTypeReassignControl.NullArguments(false, []*ua.Variant{nil})))
	require.Empty(t, lock.LockContext)

	var cl fxmethod.AutomationComponentTypeCloseConnectionsOutput
	require.NoError(t, cl.Unpack(fxmethod.AutomationComponentTypeCloseConnections.NullArguments(true, empty(1))))
	require.Nil(t, cl.Results)
}

// The contracts of OPC 10000-81 in the AC and CM namespaces, with the
// clauses and the ModellingRules of 1.00.04 and the number of arguments.
func TestContracts(t *testing.T) {
	const ac, cm = fxacid.NamespaceURI, fxcmid.NamespaceURI
	for _, c := range []struct {
		m         *uamethod.Method
		ns        string
		id, typID uint32
		clause    string
		mandatory bool
		in, out   int
	}{
		{fxmethod.AutomationComponentTypeEstablishConnections, ac, fxacid.AutomationComponentTypeEstablishConnections, fxacid.AutomationComponentType, "§6.2.4.2", true, 5, 4},
		{fxmethod.AutomationComponentTypeCloseConnections, ac, fxacid.AutomationComponentTypeCloseConnections, fxacid.AutomationComponentType, "§6.2.5.1", true, 2, 1},
		{fxmethod.FunctionalEntityTypeVerify, ac, fxacid.FunctionalEntityTypeVerify, fxacid.FunctionalEntityType, "§6.4.3", false, 1, 2},
		{fxmethod.FxAssetTypeVerifyAsset, ac, fxacid.FxAssetTypeVerifyAsset, fxacid.FxAssetType, "§6.3.3", false, 3, 3},
		{fxmethod.ControlGroupTypeEstablishControl, ac, fxacid.ControlGroupTypeEstablishControl, fxacid.ControlGroupType, "§6.5.3", false, 1, 1},
		{fxmethod.ControlGroupTypeReleaseControl, ac, fxacid.ControlGroupTypeReleaseControl, fxacid.ControlGroupType, "§6.5.4", false, 0, 0},
		{fxmethod.ControlGroupTypeReassignControl, ac, fxacid.ControlGroupTypeReassignControl, fxacid.ControlGroupType, "§6.5.5", false, 1, 1},
		{fxmethod.ConfigurationDataFolderTypeSetStoredVariables, ac, fxacid.ConfigurationDataFolderTypeSetStoredVariables, fxacid.ConfigurationDataFolderType, "§6.4.6.3", false, 1, 1},
		{fxmethod.ConfigurationDataFolderTypeClearStoredVariables, ac, fxacid.ConfigurationDataFolderTypeClearStoredVariables, fxacid.ConfigurationDataFolderType, "§6.4.6.4", false, 1, 1},
		{fxmethod.ConfigurationDataFolderTypeListStoredVariables, ac, fxacid.ConfigurationDataFolderTypeListStoredVariables, fxacid.ConfigurationDataFolderType, "§6.4.6.5", false, 0, 1},
		{fxmethod.ConnectionManagerTypeEditConnectionConfigurationSets, cm, fxcmid.ConnectionManagerTypeEditConnectionConfigurationSets, fxcmid.ConnectionManagerType, "§6.7.4", false, 2, 1},
		{fxmethod.ConnectionManagerTypeProcessConnectionConfigurationSets, cm, fxcmid.ConnectionManagerTypeProcessConnectionConfigurationSets, fxcmid.ConnectionManagerType, "§6.7.5.2", false, 2, 1},
		{fxmethod.ConnectionManagerConfigurationTypeCloseAndUpdate, cm, fxcmid.ConnectionManagerConfigurationTypeCloseAndUpdate, fxcmid.ConnectionManagerConfigurationType, "§F.3.3", true, 3, 3},
	} {
		t.Run(c.m.String(), func(t *testing.T) {
			require.Equal(t, c.id, c.m.ID)
			require.Equal(t, c.typID, c.m.ObjectTypeID)
			require.Equal(t, "OPC 10000-81 "+c.clause, c.m.Clause)
			require.Equal(t, c.mandatory, c.m.Mandatory)
			require.Equal(t, c.ns, c.m.Namespace)
			require.Equal(t, ua.NewNumericNodeID(3, c.id), c.m.NodeID(3))
			in, out := c.m.ArgumentsIn(3)
			require.Len(t, in, c.in)
			require.Len(t, out, c.out)
		})
	}
	// The DataTypes of the arguments of EstablishConnections are those of
	// the UAFX Data namespace, of which ArgumentsFor takes the index.
	m := fxmethod.AutomationComponentTypeEstablishConnections
	in, out := m.ArgumentsFor(func(uri string) uint16 {
		require.Equal(t, fxdataid.NamespaceURI, uri)
		return 9
	})
	for i, want := range []uint32{
		fxdataid.FxCommandMask, fxdataid.AssetVerificationDataType, fxdataid.ConnectionEndpointConfigurationDataType,
		fxdataid.ReserveCommunicationIDsDataType, fxdataid.CommunicationConfigurationDataType,
	} {
		require.Equal(t, ua.NewNumericNodeID(9, want), in[i].DataType, in[i].Name)
		rank := int32(1)
		if i == 0 {
			rank = -1
		}
		require.Equal(t, rank, in[i].ValueRank, in[i].Name)
	}
	require.Equal(t, ua.NewNumericNodeID(9, fxdataid.AssetVerificationResultDataType), out[0].DataType)
	// ArgumentsIn knows the AC namespace only.
	in, _ = m.ArgumentsIn(3)
	require.Equal(t, ua.NewNumericNodeID(0, fxdataid.FxCommandMask), in[0].DataType)
	// Of the CM namespace, and of namespace 0.
	in, out = fxmethod.ConnectionManagerConfigurationTypeCloseAndUpdate.ArgumentsIn(4)
	require.Equal(t, ua.NewNumericNodeID(4, fxcmid.ConnectionConfigurationSetOperation), in[2].DataType)
	require.Equal(t, ua.NewNumericNodeID(0, id.StatusCode), out[1].DataType)
	in, _ = fxmethod.FxAssetTypeVerifyAsset.ArgumentsFor(func(string) uint16 { return 9 })
	require.Equal(t, ua.NewNumericNodeID(0, id.KeyValuePair), in[1].DataType)
}

// caller is a fake server of one Method.
type caller struct {
	req *ua.CallMethodRequest
	res *ua.CallMethodResult
}

func (c *caller) Call(_ context.Context, req *ua.CallMethodRequest) (*ua.CallMethodResult, error) {
	c.req = req
	return c.res, nil
}

// TestCallAll: every Call function sends the packed input, or the zero
// input for nil, to the Method given and unpacks the outputs; a Method
// without outputs refuses outputs, and a Bad result is a CallError.
func TestCallAll(t *testing.T) {
	ctx := context.Background()
	obj := ua.NewNumericNodeID(5, 1000)
	c := &caller{}
	packed := map[string][]*ua.Variant{}
	for _, a := range filled() {
		packed[reflect.TypeOf(a).Elem().Name()] = a.Pack()
	}
	for name, f := range map[string]func() (any, error){
		"AutomationComponentTypeEstablishConnections": func() (any, error) {
			return fxmethod.CallAutomationComponentTypeEstablishConnections(ctx, c, obj, obj, nil)
		},
		"AutomationComponentTypeCloseConnections": func() (any, error) {
			return fxmethod.CallAutomationComponentTypeCloseConnections(ctx, c, obj, obj, nil)
		},
		"FunctionalEntityTypeVerify": func() (any, error) {
			return fxmethod.CallFunctionalEntityTypeVerify(ctx, c, obj, obj, nil)
		},
		"FxAssetTypeVerifyAsset": func() (any, error) {
			return fxmethod.CallFxAssetTypeVerifyAsset(ctx, c, obj, obj, nil)
		},
		"ControlGroupTypeEstablishControl": func() (any, error) {
			return fxmethod.CallControlGroupTypeEstablishControl(ctx, c, obj, obj, nil)
		},
		"ControlGroupTypeReleaseControl": func() (any, error) {
			return nil, fxmethod.CallControlGroupTypeReleaseControl(ctx, c, obj, obj)
		},
		"ControlGroupTypeReassignControl": func() (any, error) {
			return fxmethod.CallControlGroupTypeReassignControl(ctx, c, obj, obj, nil)
		},
		"ConfigurationDataFolderTypeSetStoredVariables": func() (any, error) {
			return fxmethod.CallConfigurationDataFolderTypeSetStoredVariables(ctx, c, obj, obj, nil)
		},
		"ConfigurationDataFolderTypeClearStoredVariables": func() (any, error) {
			return fxmethod.CallConfigurationDataFolderTypeClearStoredVariables(ctx, c, obj, obj, nil)
		},
		"ConfigurationDataFolderTypeListStoredVariables": func() (any, error) {
			return fxmethod.CallConfigurationDataFolderTypeListStoredVariables(ctx, c, obj, obj)
		},
		"ConnectionManagerTypeEditConnectionConfigurationSets": func() (any, error) {
			return fxmethod.CallConnectionManagerTypeEditConnectionConfigurationSets(ctx, c, obj, obj, nil)
		},
		"ConnectionManagerTypeProcessConnectionConfigurationSets": func() (any, error) {
			return fxmethod.CallConnectionManagerTypeProcessConnectionConfigurationSets(ctx, c, obj, obj, nil)
		},
		"ConnectionManagerConfigurationTypeCloseAndUpdate": func() (any, error) {
			return fxmethod.CallConnectionManagerConfigurationTypeCloseAndUpdate(ctx, c, obj, obj, nil)
		},
	} {
		t.Run(name, func(t *testing.T) {
			out, hasOut := packed[name+"Output"]
			c.res = &ua.CallMethodResult{OutputArguments: out}
			got, err := f()
			require.NoError(t, err)
			require.Equal(t, obj, c.req.MethodID)
			require.Len(t, c.req.InputArguments, len(packed[name+"Input"]), "the zero input")
			if hasOut {
				require.NotNil(t, got)
				require.Equal(t, out, got.(args).Pack())
				// Outputs that do not match the declaration.
				c.res = &ua.CallMethodResult{OutputArguments: out[1:]}
				_, err = f()
				require.ErrorIs(t, err, ua.StatusBadArgumentsMissing)
			} else {
				c.res = &ua.CallMethodResult{OutputArguments: []*ua.Variant{ua.MustVariant(true)}}
				_, err = f()
				require.ErrorIs(t, err, ua.StatusBadTooManyArguments)
			}
			c.res = &ua.CallMethodResult{StatusCode: ua.StatusBadUserAccessDenied}
			_, err = f()
			var ce *uamethod.CallError
			require.ErrorAs(t, err, &ce)
			require.ErrorIs(t, err, ua.StatusBadUserAccessDenied)
		})
	}

	// The input given is sent; outside namespace 0 the Method is needed.
	c.res = &ua.CallMethodResult{OutputArguments: packed["ControlGroupTypeEstablishControlOutput"]}
	_, err := fxmethod.CallControlGroupTypeEstablishControl(ctx, c, obj, obj, &fxmethod.ControlGroupTypeEstablishControlInput{LockContext: "urn:x"})
	require.NoError(t, err)
	require.Equal(t, []*ua.Variant{ua.MustVariant("urn:x")}, c.req.InputArguments)
	_, err = fxmethod.CallControlGroupTypeEstablishControl(ctx, c, obj, nil, nil)
	require.ErrorContains(t, err, "the NodeId of the Method is required outside namespace 0")
}
