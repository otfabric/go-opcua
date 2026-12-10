// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/server/attrs"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uamethod"
)

// addArgsMethod adds a Method of obj with the InputArguments args and the
// handler h.
func addArgsMethod(srv *Server, ns *NodeNameSpace, obj *Node, name string, args []*ua.Argument, h MethodHandler) *ua.NodeID {
	methodID := ua.NewStringNodeID(ns.ID(), name)
	m := NewFolderNode(methodID, name)
	m.SetNodeClass(ua.NodeClassMethod)
	ns.AddNode(m)
	obj.AddRef(m, RefType(id.HasComponent), true)
	eos := make([]*ua.ExtensionObject, len(args))
	for i, a := range args {
		eos[i] = ua.NewExtensionObject(a)
	}
	value := &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(eos)}
	prop := NewNode(
		ua.NewStringNodeID(ns.ID(), name+".InputArguments"),
		map[ua.AttributeID]*ua.DataValue{
			ua.AttributeIDNodeClass:  DataValueFromValue(uint32(ua.NodeClassVariable)),
			ua.AttributeIDBrowseName: DataValueFromValue(attrs.BrowseName("InputArguments")),
		},
		nil,
		func() *ua.DataValue { return value },
	)
	ns.AddNode(prop)
	m.AddRef(prop, RefType(id.HasProperty), true)
	srv.RegisterMethod(obj.ID(), methodID, h)
	return methodID
}

// addDataType adds a DataType of ns, a subtype of super (nil: none).
func addDataType(ns *NodeNameSpace, name string, super *Node) *Node {
	n := NewFolderNode(ua.NewStringNodeID(ns.ID(), name), name)
	n.SetNodeClass(ua.NodeClassDataType)
	ns.AddNode(n)
	if super != nil {
		n.AddRef(super, RefType(id.HasSubtype), false)
	}
	return n
}

func call1(t *testing.T, srv *Server, obj, method *ua.NodeID, args ...*ua.Variant) *ua.CallMethodResult {
	t.Helper()
	resp, err := (&MethodService{srv: srv}).Call(context.Background(), nil, &ua.CallRequest{
		RequestHeader: reqHeader(),
		MethodsToCall: []*ua.CallMethodRequest{{ObjectID: obj, MethodID: method, InputArguments: args}},
	}, 1)
	require.NoError(t, err)
	return resp.(*ua.CallResponse).Results[0]
}

// TestCall_ArgumentsOfOtherNamespaces: the Call service checks an argument
// whose DataType is of another namespace against the built-in type of its
// supertypes in namespace 0: a Structure is an ExtensionObject (OPC
// 10000-6 §5.1.8), a subtype of String a String. A wrong one makes the
// result Bad_InvalidArgument with Bad_TypeMismatch for it and Good for the
// others (OPC 10000-4 §5.12.2.4, Tables 61 and 62); the handler is not
// called.
func TestCall_ArgumentsOfOtherNamespaces(t *testing.T) {
	srv := newTestServer()
	ns, obj := addTestNamespace(srv)
	structure := addDataType(ns, "MyStructure", srv.Node(ua.NewNumericNodeID(0, id.Structure)))
	str := addDataType(ns, "MyString", addDataType(ns, "MyBaseString", srv.Node(ua.NewNumericNodeID(0, id.String))))
	bytes := addDataType(ns, "MyByte", srv.Node(ua.NewNumericNodeID(0, id.Byte)))
	calls := 0
	method := addArgsMethod(srv, ns, obj, "custom", []*ua.Argument{
		{Name: "s", DataType: structure.ID(), ValueRank: -1},
		{Name: "t", DataType: str.ID(), ValueRank: -1},
		{Name: "n", DataType: ua.NewNumericNodeID(0, id.Int32), ValueRank: -1},
	}, func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		calls++
		return nil, ua.StatusOK
	})
	eo := ua.MustVariant(ua.NewExtensionObject(&ua.Range{}))

	res := call1(t, srv, obj.ID(), method, eo, ua.MustVariant("x"), ua.MustVariant(int32(1)))
	require.Equal(t, ua.StatusOK, res.StatusCode)
	require.Empty(t, res.InputArgumentResults)
	require.Equal(t, 1, calls)

	res = call1(t, srv, obj.ID(), method, ua.MustVariant("x"), ua.MustVariant(int32(1)), ua.MustVariant(int32(1)))
	require.Equal(t, ua.StatusBadInvalidArgument, res.StatusCode)
	require.Equal(t, []ua.StatusCode{ua.StatusBadTypeMismatch, ua.StatusBadTypeMismatch, ua.StatusOK}, res.InputArgumentResults)
	require.Equal(t, 1, calls, "the handler is not called")

	// "A Server shall accept a ByteString if an array of Byte is expected"
	// (Table 62), for a subtype of Byte as well.
	method = addArgsMethod(srv, ns, obj, "bytes", []*ua.Argument{{Name: "b", DataType: bytes.ID(), ValueRank: 1}},
		func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
			return nil, ua.StatusOK
		})
	for _, v := range []any{[]byte{1}, ua.ByteArray{1}} {
		require.Equal(t, ua.StatusOK, call1(t, srv, obj.ID(), method, ua.MustVariant(v)).StatusCode, "%T", v)
	}
	res = call1(t, srv, obj.ID(), method, ua.MustVariant(byte(1)))
	require.Equal(t, ua.StatusBadInvalidArgument, res.StatusCode)
	require.Equal(t, []ua.StatusCode{ua.StatusBadTypeMismatch}, res.InputArgumentResults)
}

// TestArgumentBuiltinType: namespace 0 types, the supertypes of other
// namespaces, and what does not resolve (no server, an unknown DataType,
// a DataType without a supertype, a loop of HasSubtype References).
func TestArgumentBuiltinType(t *testing.T) {
	srv := newTestServer()
	ns, _ := addTestNamespace(srv)
	structure := addDataType(ns, "S", srv.Node(ua.NewNumericNodeID(0, id.Structure)))
	sub := addDataType(ns, "SubS", structure)
	orphan := addDataType(ns, "Orphan", nil)
	a := addDataType(ns, "A", nil)
	b := addDataType(ns, "B", a)
	a.AddRef(b, RefType(id.HasSubtype), false)

	typ, ok := argumentBuiltinType(srv, ua.NewNumericNodeID(0, id.Duration))
	require.True(t, ok)
	require.Equal(t, ua.TypeIDDouble, typ)
	typ, ok = argumentBuiltinType(srv, sub.ID())
	require.True(t, ok)
	require.Equal(t, ua.TypeIDExtensionObject, typ)
	for _, dt := range []*ua.NodeID{nil, orphan.ID(), a.ID(), ua.NewNumericNodeID(ns.ID(), 999)} {
		_, ok = argumentBuiltinType(srv, dt)
		require.False(t, ok, "%v", dt)
	}
	_, ok = argumentBuiltinType(nil, sub.ID())
	require.False(t, ok)
}

// TestInvalidArguments: a handler names the arguments it refuses with
// InvalidArguments or ArgumentStatus; the Call service returns them as the
// inputArgumentResults of Bad_InvalidArgument only, and only when there
// is one per input argument. The number of arguments keeps its result.
func TestInvalidArguments(t *testing.T) {
	srv := newTestServer()
	ns, obj := addTestNamespace(srv)
	int32Arg := func(name string) *ua.Argument {
		return &ua.Argument{Name: name, DataType: ua.NewNumericNodeID(0, id.Int32), ValueRank: -1}
	}
	contract := uamethod.NewMethod(uamethod.Method{Name: "M", ObjectType: "T"}, []uamethod.Argument{
		{Name: "a", DataType: id.Int32, ValueRank: -1, BuiltinType: ua.TypeIDInt32},
		{Name: "b", DataType: id.String, ValueRank: -1, BuiltinType: ua.TypeIDString},
	}, nil)
	var h func(ctx context.Context, args []*ua.Variant) ua.StatusCode
	method := addArgsMethod(srv, ns, obj, "m", []*ua.Argument{int32Arg("a"), int32Arg("b")},
		func(ctx context.Context, _, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
			return []*ua.Variant{ua.MustVariant(int32(1))}, h(ctx, args)
		})
	args := []*ua.Variant{ua.MustVariant(int32(1)), ua.MustVariant(int32(2))}
	for _, tc := range []struct {
		name    string
		h       func(ctx context.Context, args []*ua.Variant) ua.StatusCode
		status  ua.StatusCode
		results []ua.StatusCode
	}{
		{"results", func(ctx context.Context, _ []*ua.Variant) ua.StatusCode {
			return InvalidArguments(ctx, []ua.StatusCode{ua.StatusOK, ua.StatusBadOutOfRange})
		}, ua.StatusBadInvalidArgument, []ua.StatusCode{ua.StatusOK, ua.StatusBadOutOfRange}},
		{"another length", func(ctx context.Context, _ []*ua.Variant) ua.StatusCode {
			return InvalidArguments(ctx, []ua.StatusCode{ua.StatusBadOutOfRange})
		}, ua.StatusBadInvalidArgument, []ua.StatusCode{}},
		{"not Bad_InvalidArgument", func(ctx context.Context, _ []*ua.Variant) ua.StatusCode {
			require.Equal(t, ua.StatusBadInvalidArgument, InvalidArguments(ctx, []ua.StatusCode{ua.StatusOK, ua.StatusBadOutOfRange}))
			return ua.StatusBadUserAccessDenied
		}, ua.StatusBadUserAccessDenied, []ua.StatusCode{}},
		{"none", func(context.Context, []*ua.Variant) ua.StatusCode {
			return ua.StatusBadInvalidArgument
		}, ua.StatusBadInvalidArgument, []ua.StatusCode{}},
		{"Unpack", func(ctx context.Context, args []*ua.Variant) ua.StatusCode {
			var a int32
			var b string
			return ArgumentStatus(ctx, contract.UnpackArguments(false, args, &a, &b))
		}, ua.StatusBadInvalidArgument, []ua.StatusCode{ua.StatusOK, ua.StatusBadTypeMismatch}},
		{"Unpack count", func(ctx context.Context, args []*ua.Variant) ua.StatusCode {
			var a int32
			var b string
			return ArgumentStatus(ctx, contract.UnpackArguments(false, args[:1], &a, &b))
		}, ua.StatusBadArgumentsMissing, []ua.StatusCode{}},
		{"Unpack output", func(ctx context.Context, args []*ua.Variant) ua.StatusCode {
			return ArgumentStatus(ctx, &uamethod.ArgumentError{Output: true, Index: 0, Status: ua.StatusBadTypeMismatch})
		}, ua.StatusBadTypeMismatch, []ua.StatusCode{}},
		{"Unpack index beyond the arguments", func(ctx context.Context, args []*ua.Variant) ua.StatusCode {
			return ArgumentStatus(ctx, &uamethod.ArgumentError{Index: 2, Status: ua.StatusBadTypeMismatch})
		}, ua.StatusBadInvalidArgument, []ua.StatusCode{}},
		{"another error", func(ctx context.Context, args []*ua.Variant) ua.StatusCode {
			return ArgumentStatus(ctx, errors.New("x"))
		}, ua.StatusBadInvalidArgument, []ua.StatusCode{}},
	} {
		h = tc.h
		res := call1(t, srv, obj.ID(), method, args...)
		require.Equal(t, tc.status, res.StatusCode, tc.name)
		require.Equal(t, tc.results, res.InputArgumentResults, tc.name)
		require.Empty(t, res.OutputArguments, tc.name)
	}

	// Outside a call: the status only.
	require.Equal(t, ua.StatusBadInvalidArgument, InvalidArguments(context.Background(), []ua.StatusCode{ua.StatusBadTypeMismatch}))
	require.Equal(t, ua.StatusBadInvalidArgument, ArgumentStatus(context.Background(), &uamethod.ArgumentError{Index: 0, Status: ua.StatusBadTypeMismatch}))
	require.Equal(t, ua.StatusOK, ArgumentStatus(context.Background(), nil))
}

// TestCall_UnauthorizedInvalidArguments: the Call service authorizes a call
// before it looks at the arguments. A caller the AccessController, the
// RolePermissions, the AccessRestrictions or a Guard refuses gets that
// result, with no inputArgumentResults, whatever the arguments are; the
// handler is not called.
func TestCall_UnauthorizedInvalidArguments(t *testing.T) {
	for _, tc := range []struct {
		name   string
		refuse func(srv *Server, method *ua.NodeID)
		want   ua.StatusCode
	}{
		{"AccessController", func(srv *Server, _ *ua.NodeID) {
			srv.cfg.accessController = denyAllController{}
		}, ua.StatusBadUserAccessDenied},
		{"RolePermissions", func(srv *Server, method *ua.NodeID) {
			srv.cfg.accessController = NewRBACAccessController(srv)
			srv.Node(method).rolePermissions = []*ua.RolePermissionType{
				{RoleID: ua.RoleAnonymous.NodeID(), Permissions: ua.PermissionTypeBrowse},
				{RoleID: ua.RoleSecurityAdmin.NodeID(), Permissions: ua.PermissionTypeCall},
			}
		}, ua.StatusBadUserAccessDenied},
		{"AccessRestrictions", func(srv *Server, method *ua.NodeID) {
			require.NoError(t, srv.Node(method).SetAttribute(ua.AttributeIDAccessRestrictions,
				DataValueFromValue(uint16(ua.AccessRestrictionTypeEncryptionRequired))))
		}, ua.StatusBadSecurityModeInsufficient},
		{"Guard", func(srv *Server, method *ua.NodeID) {
			srv.AddGuard(&testGuard{deny: map[string]ua.StatusCode{method.String(): ua.StatusBadLocked}})
		}, ua.StatusBadLocked},
	} {
		srv := newTestServer()
		ns, obj := addTestNamespace(srv)
		calls := 0
		method := addArgsMethod(srv, ns, obj, "m", []*ua.Argument{
			{Name: "n", DataType: ua.NewNumericNodeID(0, id.Int32), ValueRank: -1},
		}, func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
			calls++
			return nil, ua.StatusOK
		})
		one, x := ua.MustVariant(int32(1)), ua.MustVariant("x")

		// Allowed: the arguments decide.
		res := call1(t, srv, obj.ID(), method, x)
		require.Equal(t, ua.StatusBadInvalidArgument, res.StatusCode, tc.name)
		require.Equal(t, []ua.StatusCode{ua.StatusBadTypeMismatch}, res.InputArgumentResults, tc.name)
		require.Equal(t, ua.StatusOK, call1(t, srv, obj.ID(), method, one).StatusCode, tc.name)
		require.Equal(t, 1, calls, tc.name)

		tc.refuse(srv, method)
		for _, args := range [][]*ua.Variant{{x}, {{}}, {nil}, {}, {one, one}, {one}} {
			res := call1(t, srv, obj.ID(), method, args...)
			require.Equal(t, tc.want, res.StatusCode, "%s %v", tc.name, args)
			require.Empty(t, res.InputArgumentResults, "%s %v", tc.name, args)
			require.Empty(t, res.OutputArguments, "%s %v", tc.name, args)
		}
		require.Equal(t, 1, calls, tc.name)
	}
}

// TestCall_TrimmedString: an input argument of the DataType TrimmedString
// with leading or trailing whitespace is Bad_TypeMismatch (Part 5 §12.43),
// which makes the result Bad_InvalidArgument (Part 4 §5.12.2.4); the
// handler is not called.
func TestCall_TrimmedString(t *testing.T) {
	srv := newTestServer()
	ns, obj := addTestNamespace(srv)
	calls := 0
	m := addArgsMethod(srv, ns, obj, "Trimmed", []*ua.Argument{
		{Name: "name", DataType: ua.NewNumericNodeID(0, id.TrimmedString), ValueRank: -1},
		{Name: "names", DataType: ua.NewNumericNodeID(0, id.TrimmedString), ValueRank: 1},
	}, func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		calls++
		return nil, ua.StatusOK
	})

	res := call1(t, srv, obj.ID(), m, ua.MustVariant("a"), ua.MustVariant([]string{"b", "c"}))
	require.Equal(t, ua.StatusOK, res.StatusCode)
	require.Equal(t, 1, calls)

	res = call1(t, srv, obj.ID(), m, ua.MustVariant("a "), ua.MustVariant([]string{"b", " c"}))
	require.Equal(t, ua.StatusBadInvalidArgument, res.StatusCode)
	require.Equal(t, []ua.StatusCode{ua.StatusBadTypeMismatch, ua.StatusBadTypeMismatch}, res.InputArgumentResults)
	require.Equal(t, 1, calls)
}
