// SPDX-License-Identifier: MIT

package gdsmethod_test

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/gds/gdsid"
	"github.com/otfabric/go-opcua/gds/gdsmethod"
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
	n := ua.NewGUIDNodeID(2, "72962b91-fa75-4ae6-8d28-b404dc7daf63")
	g := ua.NewNumericNodeID(2, gdsid.DirectoryCertificateGroupsDefaultApplicationGroup)
	rec := &ua.ExtensionObject{EncodingMask: ua.ExtensionObjectBinary, TypeID: ua.NewExpandedNodeID(ua.NewNumericNodeID(2, 134), "", 0), Value: []byte{1, 2}}
	at := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	return []args{
		&gdsmethod.DirectoryTypeFindApplicationsInput{ApplicationURI: "urn:app"},
		&gdsmethod.DirectoryTypeFindApplicationsOutput{Applications: []*ua.ExtensionObject{rec}},
		&gdsmethod.DirectoryTypeRegisterApplicationInput{Application: rec},
		&gdsmethod.DirectoryTypeRegisterApplicationOutput{ApplicationID: n},
		&gdsmethod.DirectoryTypeUpdateApplicationInput{Application: rec},
		&gdsmethod.DirectoryTypeUnregisterApplicationInput{ApplicationID: n},
		&gdsmethod.DirectoryTypeGetApplicationInput{ApplicationID: n},
		&gdsmethod.DirectoryTypeGetApplicationOutput{Application: rec},
		&gdsmethod.DirectoryTypeQueryApplicationsInput{
			StartingRecordID: 1, MaxRecordsToReturn: 2, ApplicationName: "a*", ApplicationURI: "urn:*",
			ApplicationType: 1, ProductURI: "urn:p", Capabilities: []string{"DA"},
		},
		&gdsmethod.DirectoryTypeQueryApplicationsOutput{
			LastCounterResetTime: at, NextRecordID: 3,
			Applications: []*ua.ApplicationDescription{{ApplicationURI: "urn:app", ApplicationName: ua.NewLocalizedText("app")}},
		},
		&gdsmethod.DirectoryTypeQueryServersInput{
			StartingRecordID: 1, MaxRecordsToReturn: 2, ApplicationName: "a*", ApplicationURI: "urn:*",
			ProductURI: "urn:p", ServerCapabilities: []string{"DA"},
		},
		&gdsmethod.DirectoryTypeQueryServersOutput{LastCounterResetTime: at, Servers: []*ua.ServerOnNetwork{{RecordID: 1, ServerName: "s"}}},
		&gdsmethod.CertificateDirectoryTypeStartSigningRequestInput{
			ApplicationID: n, CertificateGroupID: g, CertificateTypeID: ua.NewNumericNodeID(0, id.RsaSha256ApplicationCertificateType),
			CertificateRequest: []byte{0x30},
		},
		&gdsmethod.CertificateDirectoryTypeStartSigningRequestOutput{RequestID: n},
		&gdsmethod.CertificateDirectoryTypeStartNewKeyPairRequestInput{
			ApplicationID: n, CertificateGroupID: g, CertificateTypeID: ua.NewNumericNodeID(0, id.RsaSha256ApplicationCertificateType),
			SubjectName: "CN=a", DomainNames: []string{"h"}, PrivateKeyFormat: "PEM", PrivateKeyPassword: "pw",
		},
		&gdsmethod.CertificateDirectoryTypeStartNewKeyPairRequestOutput{RequestID: n},
		&gdsmethod.CertificateDirectoryTypeFinishRequestInput{ApplicationID: n, RequestID: n},
		&gdsmethod.CertificateDirectoryTypeFinishRequestOutput{Certificate: []byte{0x30}, PrivateKey: []byte{1}, IssuerCertificates: [][]byte{{0x31}}},
		&gdsmethod.CertificateDirectoryTypeRevokeCertificateInput{ApplicationID: n, Certificate: []byte{0x30}},
		&gdsmethod.CertificateDirectoryTypeGetCertificateGroupsInput{ApplicationID: n},
		&gdsmethod.CertificateDirectoryTypeGetCertificateGroupsOutput{CertificateGroupIDs: []*ua.NodeID{g}},
		&gdsmethod.CertificateDirectoryTypeGetCertificatesInput{ApplicationID: n, CertificateGroupID: g},
		&gdsmethod.CertificateDirectoryTypeGetCertificatesOutput{CertificateTypeIDs: []*ua.NodeID{g}, Certificates: [][]byte{{0x30}}},
		&gdsmethod.CertificateDirectoryTypeGetTrustListInput{ApplicationID: n, CertificateGroupID: g},
		&gdsmethod.CertificateDirectoryTypeGetTrustListOutput{TrustListID: n},
		&gdsmethod.CertificateDirectoryTypeGetCertificateStatusInput{ApplicationID: n, CertificateGroupID: g, CertificateTypeID: g},
		&gdsmethod.CertificateDirectoryTypeGetCertificateStatusOutput{UpdateRequired: true},
		&gdsmethod.CertificateDirectoryTypeCheckRevocationStatusInput{Certificate: []byte{0x30}},
		&gdsmethod.CertificateDirectoryTypeCheckRevocationStatusOutput{CertificateStatus: ua.StatusBadCertificateRevoked, ValidityTime: at},
	}
}

func fresh(a args) args { return reflect.New(reflect.TypeOf(a).Elem()).Interface().(args) }

func TestPackUnpackRoundTrip(t *testing.T) {
	for _, a := range filled() {
		t.Run(reflect.TypeOf(a).Elem().Name(), func(t *testing.T) {
			got := fresh(a)
			require.NoError(t, got.Unpack(a.Pack()))
			require.Equal(t, a, got)
			// The zero value round-trips too: a nil NodeId is the null
			// NodeId, a nil ExtensionObject the null ExtensionObject.
			require.NoError(t, fresh(a).Unpack(fresh(a).Pack()))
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
				bad := a.Pack()
				bad[i] = ua.MustVariant(true)
				if vs[i].Type() == ua.TypeIDBoolean {
					bad[i] = ua.MustVariant("x")
				}
				err := got.Unpack(bad)
				require.ErrorIs(t, err, ua.StatusBadTypeMismatch, "argument %d", i)
				var ae *uamethod.ArgumentError
				require.ErrorAs(t, err, &ae)
				require.Equal(t, i, ae.Index)
				require.Equal(t, fresh(a), got, "unchanged on error")
				// The null Variant is of no type.
				bad[i] = nil
				require.ErrorIs(t, got.Unpack(bad), ua.StatusBadTypeMismatch, "argument %d null", i)
			}
		})
	}
}

// The contracts of DirectoryType (OPC 10000-12 §6.5) and
// CertificateDirectoryType (§7.9) in the GDS namespace, with the clauses of
// 1.05.07; RevokeCertificate, GetCertificates and CheckRevocationStatus
// are Optional.
func TestContracts(t *testing.T) {
	for _, c := range []struct {
		m         *uamethod.Method
		id, typID uint32
		clause    string
		mandatory bool
		in, out   int
	}{
		{gdsmethod.DirectoryTypeFindApplications, gdsid.DirectoryTypeFindApplications, gdsid.DirectoryType, "OPC 10000-12 §6.5.4", true, 1, 1},
		{gdsmethod.DirectoryTypeRegisterApplication, gdsid.DirectoryTypeRegisterApplication, gdsid.DirectoryType, "OPC 10000-12 §6.5.6", true, 1, 1},
		{gdsmethod.DirectoryTypeUpdateApplication, gdsid.DirectoryTypeUpdateApplication, gdsid.DirectoryType, "OPC 10000-12 §6.5.7", true, 1, 0},
		{gdsmethod.DirectoryTypeUnregisterApplication, gdsid.DirectoryTypeUnregisterApplication, gdsid.DirectoryType, "OPC 10000-12 §6.5.8", true, 1, 0},
		{gdsmethod.DirectoryTypeGetApplication, gdsid.DirectoryTypeGetApplication, gdsid.DirectoryType, "OPC 10000-12 §6.5.9", true, 1, 1},
		{gdsmethod.DirectoryTypeQueryApplications, gdsid.DirectoryTypeQueryApplications, gdsid.DirectoryType, "OPC 10000-12 §6.5.10", true, 7, 3},
		{gdsmethod.DirectoryTypeQueryServers, gdsid.DirectoryTypeQueryServers, gdsid.DirectoryType, "OPC 10000-12 §6.5.11", true, 6, 2},
		{gdsmethod.CertificateDirectoryTypeStartSigningRequest, gdsid.CertificateDirectoryTypeStartSigningRequest, gdsid.CertificateDirectoryType, "OPC 10000-12 §7.9.3", true, 4, 1},
		{gdsmethod.CertificateDirectoryTypeStartNewKeyPairRequest, gdsid.CertificateDirectoryTypeStartNewKeyPairRequest, gdsid.CertificateDirectoryType, "OPC 10000-12 §7.9.4", true, 7, 1},
		{gdsmethod.CertificateDirectoryTypeFinishRequest, gdsid.CertificateDirectoryTypeFinishRequest, gdsid.CertificateDirectoryType, "OPC 10000-12 §7.9.5", true, 2, 3},
		{gdsmethod.CertificateDirectoryTypeRevokeCertificate, gdsid.CertificateDirectoryTypeRevokeCertificate, gdsid.CertificateDirectoryType, "OPC 10000-12 §7.9.6", false, 2, 0},
		{gdsmethod.CertificateDirectoryTypeGetCertificateGroups, gdsid.CertificateDirectoryTypeGetCertificateGroups, gdsid.CertificateDirectoryType, "OPC 10000-12 §7.9.7", true, 1, 1},
		{gdsmethod.CertificateDirectoryTypeGetCertificates, gdsid.CertificateDirectoryTypeGetCertificates, gdsid.CertificateDirectoryType, "OPC 10000-12 §7.9.8", false, 2, 2},
		{gdsmethod.CertificateDirectoryTypeGetTrustList, gdsid.CertificateDirectoryTypeGetTrustList, gdsid.CertificateDirectoryType, "OPC 10000-12 §7.9.9", true, 2, 1},
		{gdsmethod.CertificateDirectoryTypeGetCertificateStatus, gdsid.CertificateDirectoryTypeGetCertificateStatus, gdsid.CertificateDirectoryType, "OPC 10000-12 §7.9.10", true, 3, 1},
		{gdsmethod.CertificateDirectoryTypeCheckRevocationStatus, gdsid.CertificateDirectoryTypeCheckRevocationStatus, gdsid.CertificateDirectoryType, "OPC 10000-12 §7.9.11", false, 1, 2},
	} {
		t.Run(c.m.String(), func(t *testing.T) {
			require.Equal(t, c.id, c.m.ID)
			require.Equal(t, c.typID, c.m.ObjectTypeID)
			require.Equal(t, c.clause, c.m.Clause)
			require.Equal(t, c.mandatory, c.m.Mandatory)
			require.Equal(t, gdsid.NamespaceURI, c.m.Namespace)
			require.Equal(t, ua.NewNumericNodeID(3, c.id), c.m.NodeID(3))
			in, out := c.m.ArgumentsIn(3)
			require.Len(t, in, c.in)
			require.Len(t, out, c.out)
		})
	}
	// An ApplicationRecordDataType (§6.5.5) is a DataType of the GDS
	// namespace, the others of namespace 0; UtcTime is a DateTime.
	in, _ := gdsmethod.DirectoryTypeRegisterApplication.ArgumentsIn(3)
	require.Equal(t, ua.NewNumericNodeID(3, gdsid.ApplicationRecordDataType), in[0].DataType)
	_, out := gdsmethod.DirectoryTypeQueryApplications.ArgumentsIn(3)
	require.Equal(t, ua.NewNumericNodeID(0, id.UtcTime), out[0].DataType)
	require.Equal(t, ua.NewNumericNodeID(0, id.ApplicationDescription), out[2].DataType)
	require.Equal(t, int32(1), out[2].ValueRank)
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
	obj := ua.NewNumericNodeID(2, gdsid.Directory)
	c := &caller{}
	outputs := map[string][]*ua.Variant{}
	for _, a := range filled() {
		outputs[reflect.TypeOf(a).Elem().Name()] = a.Pack()
	}
	type call func(in bool) (any, error)
	for name, f := range map[string]call{
		"DirectoryTypeFindApplications": func(in bool) (any, error) {
			return gdsmethod.CallDirectoryTypeFindApplications(ctx, c, obj, obj, nil)
		},
		"DirectoryTypeRegisterApplication": func(bool) (any, error) {
			return gdsmethod.CallDirectoryTypeRegisterApplication(ctx, c, obj, obj, nil)
		},
		"DirectoryTypeUpdateApplication": func(bool) (any, error) {
			return nil, gdsmethod.CallDirectoryTypeUpdateApplication(ctx, c, obj, obj, nil)
		},
		"DirectoryTypeUnregisterApplication": func(bool) (any, error) {
			return nil, gdsmethod.CallDirectoryTypeUnregisterApplication(ctx, c, obj, obj, nil)
		},
		"DirectoryTypeGetApplication": func(bool) (any, error) {
			return gdsmethod.CallDirectoryTypeGetApplication(ctx, c, obj, obj, nil)
		},
		"DirectoryTypeQueryApplications": func(bool) (any, error) {
			return gdsmethod.CallDirectoryTypeQueryApplications(ctx, c, obj, obj, nil)
		},
		"DirectoryTypeQueryServers": func(bool) (any, error) {
			return gdsmethod.CallDirectoryTypeQueryServers(ctx, c, obj, obj, nil)
		},
		"CertificateDirectoryTypeStartSigningRequest": func(bool) (any, error) {
			return gdsmethod.CallCertificateDirectoryTypeStartSigningRequest(ctx, c, obj, obj, nil)
		},
		"CertificateDirectoryTypeStartNewKeyPairRequest": func(bool) (any, error) {
			return gdsmethod.CallCertificateDirectoryTypeStartNewKeyPairRequest(ctx, c, obj, obj, nil)
		},
		"CertificateDirectoryTypeFinishRequest": func(bool) (any, error) {
			return gdsmethod.CallCertificateDirectoryTypeFinishRequest(ctx, c, obj, obj, nil)
		},
		"CertificateDirectoryTypeRevokeCertificate": func(bool) (any, error) {
			return nil, gdsmethod.CallCertificateDirectoryTypeRevokeCertificate(ctx, c, obj, obj, nil)
		},
		"CertificateDirectoryTypeGetCertificateGroups": func(bool) (any, error) {
			return gdsmethod.CallCertificateDirectoryTypeGetCertificateGroups(ctx, c, obj, obj, nil)
		},
		"CertificateDirectoryTypeGetCertificates": func(bool) (any, error) {
			return gdsmethod.CallCertificateDirectoryTypeGetCertificates(ctx, c, obj, obj, nil)
		},
		"CertificateDirectoryTypeGetTrustList": func(bool) (any, error) {
			return gdsmethod.CallCertificateDirectoryTypeGetTrustList(ctx, c, obj, obj, nil)
		},
		"CertificateDirectoryTypeGetCertificateStatus": func(bool) (any, error) {
			return gdsmethod.CallCertificateDirectoryTypeGetCertificateStatus(ctx, c, obj, obj, nil)
		},
		"CertificateDirectoryTypeCheckRevocationStatus": func(bool) (any, error) {
			return gdsmethod.CallCertificateDirectoryTypeCheckRevocationStatus(ctx, c, obj, obj, nil)
		},
	} {
		t.Run(name, func(t *testing.T) {
			out, hasOut := outputs[name+"Output"]
			c.res = &ua.CallMethodResult{OutputArguments: out}
			got, err := f(false)
			require.NoError(t, err)
			require.Equal(t, obj, c.req.MethodID)
			require.NotEmpty(t, c.req.InputArguments, "the zero input")
			if hasOut {
				require.NotNil(t, got)
				// Outputs that do not match the declaration.
				c.res = &ua.CallMethodResult{OutputArguments: out[1:]}
				_, err = f(false)
				require.ErrorIs(t, err, ua.StatusBadArgumentsMissing)
			} else {
				c.res = &ua.CallMethodResult{OutputArguments: []*ua.Variant{ua.MustVariant(true)}}
				_, err = f(false)
				require.ErrorIs(t, err, ua.StatusBadTooManyArguments)
			}
			c.res = &ua.CallMethodResult{StatusCode: ua.StatusBadUserAccessDenied}
			_, err = f(false)
			var ce *uamethod.CallError
			require.ErrorAs(t, err, &ce)
			require.ErrorIs(t, err, ua.StatusBadUserAccessDenied)
		})
	}

	// The input given is sent; outside namespace 0 the Method is needed.
	c.res = &ua.CallMethodResult{OutputArguments: outputs["DirectoryTypeFindApplicationsOutput"]}
	_, err := gdsmethod.CallDirectoryTypeFindApplications(ctx, c, obj, obj, &gdsmethod.DirectoryTypeFindApplicationsInput{ApplicationURI: "urn:x"})
	require.NoError(t, err)
	require.Equal(t, []*ua.Variant{ua.MustVariant("urn:x")}, c.req.InputArguments)
	_, err = gdsmethod.CallDirectoryTypeFindApplications(ctx, c, obj, nil, nil)
	require.ErrorContains(t, err, "the NodeId of the Method is required outside namespace 0")
}
