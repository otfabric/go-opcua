// SPDX-License-Identifier: MIT

package methodargs_test

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/di/dimethod"
	"github.com/otfabric/go-opcua/internal/methodargs"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx/fxmethod"
	"github.com/otfabric/go-opcua/uamethod"
)

var bad = ua.StatusBadTypeMismatch

// call returns a context of a call with n input arguments.
func call(n int) (context.Context, *methodargs.Results) {
	r := &methodargs.Results{N: n}
	return methodargs.With(context.Background(), r), r
}

// TestRefuse: Bad_InvalidArgument with one inputArgumentResult per input
// argument (OPC 10000-4 §5.12.2.2), in a call and for its number of arguments.
func TestRefuse(t *testing.T) {
	ctx, r := call(2)
	codes := []ua.StatusCode{ua.StatusOK, ua.StatusBadOutOfRange}
	require.Equal(t, ua.StatusBadInvalidArgument, methodargs.Refuse(ctx, codes))
	require.Equal(t, codes, r.Codes)
	codes[0] = bad
	require.Equal(t, ua.StatusOK, r.Codes[0], "the codes are copied")

	ctx, r = call(1)
	require.Equal(t, ua.StatusBadInvalidArgument, methodargs.Refuse(ctx, codes))
	require.Nil(t, r.Codes)
	require.Equal(t, ua.StatusBadInvalidArgument, methodargs.Refuse(context.Background(), codes))
}

// TestOutOfRange: the arguments that are out of range are those of the names,
// for Bad_InvalidArgument only.
func TestOutOfRange(t *testing.T) {
	m := uamethod.FileTypeRead
	ctx, r := call(2)
	require.Equal(t, ua.StatusOK, methodargs.OutOfRange(ctx, ua.StatusOK, m, "Length"))
	require.Equal(t, ua.StatusBadNotFound, methodargs.OutOfRange(ctx, ua.StatusBadNotFound, m, "Length"))
	require.Equal(t, ua.StatusBadInvalidArgument, methodargs.OutOfRange(ctx, ua.StatusBadInvalidArgument, m))
	require.Nil(t, r.Codes)
	require.Equal(t, ua.StatusBadInvalidArgument, methodargs.OutOfRange(ctx, ua.StatusBadInvalidArgument, m, "Length"))
	require.Equal(t, []ua.StatusCode{ua.StatusOK, ua.StatusBadOutOfRange}, r.Codes)
	require.Equal(t, ua.StatusBadInvalidArgument, methodargs.OutOfRange(ctx, ua.StatusBadInvalidArgument, m, "Length", "FileHandle"))
	require.Equal(t, []ua.StatusCode{ua.StatusBadOutOfRange, ua.StatusBadOutOfRange}, r.Codes)
}

func TestError(t *testing.T) {
	ctx, r := call(2)
	refused := &uamethod.ArgumentError{Index: 1, Status: bad}
	require.Equal(t, ua.StatusBadInvalidArgument, methodargs.Error(ctx, refused))
	require.Equal(t, []ua.StatusCode{ua.StatusOK, bad}, r.Codes)

	r.Codes = nil
	for _, err := range []error{
		errors.New("x"),
		&uamethod.ArgumentError{Index: 1, Status: bad, Output: true},
		&uamethod.ArgumentError{Index: -1, Status: ua.StatusBadArgumentsMissing},
		&uamethod.ArgumentError{Index: 2, Status: bad},
	} {
		require.Equal(t, uamethod.StatusOf(err), methodargs.Error(ctx, err))
	}
	require.Equal(t, ua.StatusBadInvalidArgument, methodargs.Error(context.Background(), refused))
	require.Nil(t, r.Codes)
}

// TestUnpackNull: a nil and a null Variant are the null value of an argument
// that has one (OPC 10000-6 §5.1.2 Table 1, §5.1.9), and the wrong type of
// another; the arguments are not changed.
func TestUnpackNull(t *testing.T) {
	for _, null := range []*ua.Variant{nil, {}} {
		// NodeId, NodeId, ByteString, ByteString[], String, ByteString.
		ctx, r := call(6)
		args := []*ua.Variant{null, null, null, null, null, null}
		var in uamethod.ServerConfigurationTypeUpdateCertificateInput
		require.Equal(t, ua.StatusOK, methodargs.Unpack(ctx, uamethod.ServerConfigurationTypeUpdateCertificate, args, &in))
		require.True(t, ua.NewTwoByteNodeID(0).Equal(in.CertificateGroupID))
		require.Empty(t, in.Certificate)
		require.Empty(t, in.IssuerCertificates)
		require.Empty(t, in.PrivateKeyFormat)
		require.Nil(t, r.Codes)
		require.Same(t, null, args[4])

		// ServerState, DateTime, UInt32, LocalizedText, Boolean.
		ctx, r = call(5)
		var req uamethod.ServerTypeRequestServerStateChangeInput
		require.Equal(t, ua.StatusBadInvalidArgument, methodargs.Unpack(ctx, uamethod.ServerTypeRequestServerStateChange, args[:5], &req))
		require.Equal(t, []ua.StatusCode{bad, ua.StatusOK, bad, ua.StatusOK, bad}, r.Codes)
	}
}

// TestUnpackTypes: every argument of a wrong type or ValueRank is named, and
// not only the first one; the number of arguments has no
// inputArgumentResults (OPC 10000-4 §5.12.2.4, Table 61).
func TestUnpackTypes(t *testing.T) {
	m := uamethod.ServerConfigurationTypeCreateSelfSignedCertificate
	ctx, r := call(7)
	valid := &uamethod.ServerConfigurationTypeCreateSelfSignedCertificateInput{SubjectName: "CN=x", DNSNames: []string{"a"}, LifetimeInDays: 1}
	var in uamethod.ServerConfigurationTypeCreateSelfSignedCertificateInput
	require.Equal(t, ua.StatusOK, methodargs.Unpack(ctx, m, valid.Pack(), &in))
	require.Equal(t, "CN=x", in.SubjectName)
	require.Equal(t, []string{"a"}, in.DNSNames)

	args := valid.Pack()
	args[0], args[3], args[4], args[6] = ua.MustVariant("x"), ua.MustVariant("a"), ua.MustVariant([][]string{{"a"}}), ua.MustVariant(int32(1))
	in = uamethod.ServerConfigurationTypeCreateSelfSignedCertificateInput{}
	require.Equal(t, ua.StatusBadInvalidArgument, methodargs.Unpack(ctx, m, args, &in))
	require.Equal(t, []ua.StatusCode{bad, 0, 0, bad, bad, 0, bad}, r.Codes)
	require.Equal(t, "x", args[0].Value(), "the arguments are not changed")

	r.Codes = nil
	require.Equal(t, ua.StatusBadArgumentsMissing, methodargs.Unpack(ctx, m, args[:6], &in))
	require.Equal(t, ua.StatusBadTooManyArguments, methodargs.Unpack(ctx, m, append(args, nil), &in))
	require.Nil(t, r.Codes)
}

// TestUnpackStructures: a Structure the library does not know, or a null one,
// is the wrong type; but a null one of the defaults, and one the Input has
// undecoded.
func TestUnpackStructures(t *testing.T) {
	m := uamethod.RoleTypeRemoveIdentity
	unknown := ua.NewExtensionObject(nil)
	unknown.TypeID = ua.NewNumericExpandedNodeID(9, 1)
	rule := ua.NewExtensionObject(&ua.IdentityMappingRuleType{Criteria: "x"})
	for _, tc := range []struct {
		name         string
		v            *ua.Variant
		want, orNull ua.StatusCode
	}{
		{"a rule", ua.MustVariant(rule), ua.StatusOK, ua.StatusOK},
		{"a null Variant", &ua.Variant{}, ua.StatusBadInvalidArgument, ua.StatusOK},
		{"a null ExtensionObject", ua.MustVariant(ua.NewExtensionObject(nil)), ua.StatusBadInvalidArgument, ua.StatusOK},
		{"an unknown Structure", ua.MustVariant(unknown), ua.StatusBadInvalidArgument, ua.StatusBadInvalidArgument},
		{"another Structure", ua.MustVariant(ua.NewExtensionObject(&ua.Range{})), ua.StatusBadInvalidArgument, ua.StatusBadInvalidArgument},
		{"an array", ua.MustVariant([]*ua.ExtensionObject{rule}), ua.StatusBadInvalidArgument, ua.StatusBadInvalidArgument},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, defaults := range [][]string{nil, {"Rule"}} {
				ctx, r := call(1)
				var in uamethod.RoleTypeRemoveIdentityInput
				want := tc.want
				if defaults != nil {
					want = tc.orNull
				}
				require.Equal(t, want, methodargs.Unpack(ctx, m, []*ua.Variant{tc.v}, &in, defaults...))
				if want != ua.StatusOK {
					require.Equal(t, []ua.StatusCode{bad}, r.Codes)
					continue
				}
				require.Nil(t, r.Codes)
				require.Equal(t, tc.name == "a rule", in.Rule != nil)
			}
		})
	}

	// An array with a null Structure; no array at all.
	ctx, r := call(1)
	var add uamethod.PublishSubscribeTypeAddConnectionInput
	require.Equal(t, ua.StatusBadInvalidArgument, methodargs.Unpack(ctx, uamethod.PublishSubscribeTypeAddConnection, []*ua.Variant{nil}, &add))
	require.Equal(t, []ua.StatusCode{bad}, r.Codes)
	ctx, r = call(4)
	var items uamethod.DataSetFolderTypeAddPublishedDataItemsInput
	args := items.Pack()
	args[3] = ua.MustVariant([]*ua.ExtensionObject{ua.NewExtensionObject(&ua.PublishedVariableDataType{}), nil})
	require.Equal(t, ua.StatusBadInvalidArgument, methodargs.Unpack(ctx, uamethod.DataSetFolderTypeAddPublishedDataItems, args, &items))
	require.Equal(t, []ua.StatusCode{0, 0, 0, bad}, r.Codes)
	args[3] = nil
	require.Equal(t, ua.StatusOK, methodargs.Unpack(ctx, uamethod.DataSetFolderTypeAddPublishedDataItems, args, &items))

	// Structures of another namespace: the caller's to check.
	est := fxmethod.AutomationComponentTypeEstablishConnections
	ctx, r = call(5)
	var in fxmethod.AutomationComponentTypeEstablishConnectionsInput
	args = in.Pack()
	args[1], args[0] = ua.MustVariant([]*ua.ExtensionObject{unknown}), ua.MustVariant(uint32(1))
	require.Equal(t, ua.StatusOK, methodargs.Unpack(ctx, est, args, &in))
	require.Nil(t, r.Codes)
	require.Len(t, in.AssetVerifications, 1)
}

// TestPack: the arguments have the declared built-in types; other values are
// a fault of the generated code.
func TestPack(t *testing.T) {
	m := dimethod.LockingServicesTypeInitLock
	require.Equal(t, []*ua.Variant{ua.MustVariant("x")}, methodargs.Pack(m, false, "x"))
	require.Equal(t, []*ua.Variant{ua.MustVariant(int32(-1))}, methodargs.Pack(m, true, int32(-1)))
	require.Panics(t, func() { methodargs.Pack(m, false, 1) })
	require.Panics(t, func() { methodargs.Pack(m, false) })
}
