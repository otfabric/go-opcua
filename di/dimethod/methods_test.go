// SPDX-License-Identifier: MIT

package dimethod_test

import (
	"context"
	"reflect"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/di/diid"
	"github.com/otfabric/go-opcua/di/dimethod"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uamethod"
)

type args interface {
	Pack() []*ua.Variant
	Unpack([]*ua.Variant) error
}

// filled returns the arguments of the contracts with a value other than
// the zero value in every field.
func filled() []args {
	return []args{
		&dimethod.LockingServicesTypeInitLockInput{Context: "parameterization"},
		&dimethod.LockingServicesTypeInitLockOutput{InitLockStatus: -2},
		&dimethod.LockingServicesTypeRenewLockOutput{RenewLockStatus: -1},
		&dimethod.LockingServicesTypeExitLockOutput{ExitLockStatus: -1},
		&dimethod.LockingServicesTypeBreakLockOutput{BreakLockStatus: -1},
	}
}

func fresh(a args) args { return reflect.New(reflect.TypeOf(a).Elem()).Interface().(args) }

func TestPackUnpackRoundTrip(t *testing.T) {
	for _, a := range filled() {
		t.Run(reflect.TypeOf(a).Elem().Name(), func(t *testing.T) {
			got := fresh(a)
			require.NoError(t, got.Unpack(a.Pack()))
			require.Equal(t, a, got)
			require.NoError(t, fresh(a).Unpack(fresh(a).Pack()))
		})
	}
}

func TestUnpackErrors(t *testing.T) {
	for _, a := range filled() {
		t.Run(reflect.TypeOf(a).Elem().Name(), func(t *testing.T) {
			got := fresh(a)
			require.ErrorIs(t, got.Unpack(nil), ua.StatusBadArgumentsMissing)
			require.ErrorIs(t, got.Unpack(append(a.Pack(), ua.MustVariant(int32(1)))), ua.StatusBadTooManyArguments)
			for what, v := range map[string]*ua.Variant{
				"another built-in type": ua.MustVariant(1.5),
				"null":                  nil,
				"an array":              ua.MustVariant([]int32{1}),
				"an array of String":    ua.MustVariant([]string{"x"}),
			} {
				err := got.Unpack([]*ua.Variant{v})
				require.ErrorIs(t, err, ua.StatusBadTypeMismatch, what)
				var ae *uamethod.ArgumentError
				require.ErrorAs(t, err, &ae)
				require.Equal(t, 0, ae.Index)
				require.Equal(t, fresh(a), got, "unchanged on error")
			}
		})
	}
	// An empty Variant is the null String (OPC 10000-6 §5.1.9), and no
	// Int32.
	var in dimethod.LockingServicesTypeInitLockInput
	require.NoError(t, in.Unpack(dimethod.LockingServicesTypeInitLock.NullArguments(false, []*ua.Variant{{}})))
	require.Empty(t, in.Context)
	var out dimethod.LockingServicesTypeInitLockOutput
	require.ErrorIs(t, out.Unpack(dimethod.LockingServicesTypeInitLock.NullArguments(true, []*ua.Variant{{}})), ua.StatusBadTypeMismatch)
}

// The contracts of LockingServicesType (OPC 10000-100 §7.2, Table 65: every
// Method is Mandatory) with the clauses of 1.05 and their arguments (Tables
// 68, 70, 72 and 74).
func TestContracts(t *testing.T) {
	for _, c := range []struct {
		m      *uamethod.Method
		id     uint32
		clause string
		in     []string
		out    string
	}{
		{dimethod.LockingServicesTypeInitLock, diid.LockingServicesTypeInitLock, "§7.5", []string{"Context"}, "InitLockStatus"},
		{dimethod.LockingServicesTypeExitLock, diid.LockingServicesTypeExitLock, "§7.6", nil, "ExitLockStatus"},
		{dimethod.LockingServicesTypeRenewLock, diid.LockingServicesTypeRenewLock, "§7.7", nil, "RenewLockStatus"},
		{dimethod.LockingServicesTypeBreakLock, diid.LockingServicesTypeBreakLock, "§7.8", nil, "BreakLockStatus"},
	} {
		t.Run(c.m.String(), func(t *testing.T) {
			require.Equal(t, c.id, c.m.ID)
			require.Equal(t, uint32(diid.LockingServicesType), c.m.ObjectTypeID)
			require.Equal(t, "OPC 10000-100 "+c.clause, c.m.Clause)
			require.True(t, c.m.Mandatory)
			require.Equal(t, diid.NamespaceURI, c.m.Namespace)
			require.Equal(t, ua.NewNumericNodeID(3, c.id), c.m.NodeID(3))
			require.Empty(t, c.m.Events)
			in, out := c.m.ArgumentsIn(3)
			require.Len(t, in, len(c.in))
			for i, a := range in {
				require.Equal(t, c.in[i], a.Name)
				require.Equal(t, ua.NewNumericNodeID(0, id.String), a.DataType)
			}
			require.Len(t, out, 1)
			require.Equal(t, c.out, out[0].Name)
			require.Equal(t, ua.NewNumericNodeID(0, id.Int32), out[0].DataType)
		})
	}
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
// input for nil, to the Method given and unpacks the output; a Bad result
// is a CallError.
func TestCallAll(t *testing.T) {
	ctx := context.Background()
	obj := ua.NewNumericNodeID(5, 1000)
	c := &caller{}
	packed := map[string][]*ua.Variant{}
	for _, a := range filled() {
		packed[reflect.TypeOf(a).Elem().Name()] = a.Pack()
	}
	for name, f := range map[string]func() (args, error){
		"LockingServicesTypeInitLock": func() (args, error) {
			return dimethod.CallLockingServicesTypeInitLock(ctx, c, obj, obj, nil)
		},
		"LockingServicesTypeRenewLock": func() (args, error) {
			return dimethod.CallLockingServicesTypeRenewLock(ctx, c, obj, obj)
		},
		"LockingServicesTypeExitLock": func() (args, error) {
			return dimethod.CallLockingServicesTypeExitLock(ctx, c, obj, obj)
		},
		"LockingServicesTypeBreakLock": func() (args, error) {
			return dimethod.CallLockingServicesTypeBreakLock(ctx, c, obj, obj)
		},
	} {
		t.Run(name, func(t *testing.T) {
			out := packed[name+"Output"]
			c.res = &ua.CallMethodResult{OutputArguments: out}
			got, err := f()
			require.NoError(t, err)
			require.Equal(t, obj, c.req.MethodID)
			require.Len(t, c.req.InputArguments, len(packed[name+"Input"]), "the zero input")
			require.Equal(t, out, got.Pack())
			c.res = &ua.CallMethodResult{}
			_, err = f()
			require.ErrorIs(t, err, ua.StatusBadArgumentsMissing)
			c.res = &ua.CallMethodResult{StatusCode: ua.StatusBadUserAccessDenied}
			_, err = f()
			var ce *uamethod.CallError
			require.ErrorAs(t, err, &ce)
			require.ErrorIs(t, err, ua.StatusBadUserAccessDenied)
		})
	}

	// The input given is sent; outside namespace 0 the Method is needed.
	c.res = &ua.CallMethodResult{OutputArguments: packed["LockingServicesTypeInitLockOutput"]}
	out, err := dimethod.CallLockingServicesTypeInitLock(ctx, c, obj, obj, &dimethod.LockingServicesTypeInitLockInput{Context: "x"})
	require.NoError(t, err)
	require.Equal(t, int32(-2), out.InitLockStatus)
	require.Equal(t, []*ua.Variant{ua.MustVariant("x")}, c.req.InputArguments)
	_, err = dimethod.CallLockingServicesTypeInitLock(ctx, c, obj, nil, nil)
	require.ErrorContains(t, err, "the NodeId of the Method is required outside namespace 0")
}
