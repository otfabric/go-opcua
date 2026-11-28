// SPDX-License-Identifier: MIT

package gdsserver

import (
	"slices"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/gds"
	"github.com/otfabric/go-opcua/gds/gdsid"
	"github.com/otfabric/go-opcua/gds/gdsmethod"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uamethod"
)

// directoryMethods are the Methods of the Directory with their contracts.
var directoryMethods = []struct {
	id       uint32
	contract *uamethod.Method
	cert     bool // a CertificateDirectoryType Method
}{
	{gdsid.DirectoryFindApplications, gdsmethod.DirectoryTypeFindApplications, false},
	{gdsid.DirectoryRegisterApplication, gdsmethod.DirectoryTypeRegisterApplication, false},
	{gdsid.DirectoryUpdateApplication, gdsmethod.DirectoryTypeUpdateApplication, false},
	{gdsid.DirectoryUnregisterApplication, gdsmethod.DirectoryTypeUnregisterApplication, false},
	{gdsid.DirectoryGetApplication, gdsmethod.DirectoryTypeGetApplication, false},
	{gdsid.DirectoryQueryApplications, gdsmethod.DirectoryTypeQueryApplications, false},
	{gdsid.DirectoryQueryServers, gdsmethod.DirectoryTypeQueryServers, false},
	{gdsid.DirectoryStartSigningRequest, gdsmethod.CertificateDirectoryTypeStartSigningRequest, true},
	{gdsid.DirectoryStartNewKeyPairRequest, gdsmethod.CertificateDirectoryTypeStartNewKeyPairRequest, true},
	{gdsid.DirectoryFinishRequest, gdsmethod.CertificateDirectoryTypeFinishRequest, true},
	{gdsid.DirectoryRevokeCertificate, gdsmethod.CertificateDirectoryTypeRevokeCertificate, true},
	{gdsid.DirectoryGetCertificateGroups, gdsmethod.CertificateDirectoryTypeGetCertificateGroups, true},
	{gdsid.DirectoryGetCertificates, gdsmethod.CertificateDirectoryTypeGetCertificates, true},
	{gdsid.DirectoryGetTrustList, gdsmethod.CertificateDirectoryTypeGetTrustList, true},
	{gdsid.DirectoryGetCertificateStatus, gdsmethod.CertificateDirectoryTypeGetCertificateStatus, true},
	{gdsid.DirectoryCheckRevocationStatus, gdsmethod.CertificateDirectoryTypeCheckRevocationStatus, true},
}

// statuses returns n StatusCodes sc.
func statuses(n int, sc ua.StatusCode) []ua.StatusCode {
	out := make([]ua.StatusCode, n)
	for i := range out {
		out[i] = sc
	}
	return out
}

// TestCall_InvalidArguments calls every Method of the Directory over the
// wire with arguments of the wrong type. "Bad_InvalidArgument ... Used to
// indicate in the operation level results that one or more of the input
// arguments are invalid. The inputArgumentResults contain the specific
// status code for each invalid argument" (OPC 10000-4 §5.12.2.4, Table
// 61), Bad_TypeMismatch "that an input argument does not have the correct
// data type" and Bad_DecodingError "that an input argument with a
// Structure DataType cannot be decoded" (Table 62), Good for the others,
// in the order of the inputArguments (§5.12.2.2). The number of arguments
// keeps Bad_ArgumentsMissing and Bad_TooManyArguments, with no
// inputArgumentResults. None of the calls changes the Directory: no store
// write, no application, no request.
func TestCall_InvalidArguments(t *testing.T) {
	t.Parallel()
	e := newEnv(t, Config{SelfAdmin: selfAdminAll, AutoApprove: true})
	ctx := ctxT(t)
	appID := e.registerClient()
	before, err := e.store.Load(ctx)
	require.NoError(t, err)
	var (
		mu     sync.Mutex
		writes []string
	)
	e.store.failWith(func(op string) error {
		if op != "Load" {
			mu.Lock()
			writes = append(writes, op)
			mu.Unlock()
		}
		return nil
	})
	dir := e.dial(dialOpts{user: userDiscoveryAdmin})
	ca := e.dial(dialOpts{user: userCAAdmin})

	// Every argument of the wrong type: the Call service refuses them,
	// the ApplicationRecordDataType of the GDS namespace (an
	// ExtensionObject) among them.
	for _, m := range directoryMethods {
		c := dir
		if m.cert {
			c = ca
		}
		n := len(m.contract.InputArguments())
		res := e.rawResult(c, m.id, slices.Repeat([]*ua.Variant{ua.MustVariant(1.5)}, n)...)
		require.Equal(t, ua.StatusBadInvalidArgument, res.StatusCode, m.contract.String())
		require.Equal(t, statuses(n, ua.StatusBadTypeMismatch), res.InputArgumentResults, m.contract.String())
		require.Empty(t, res.OutputArguments, m.contract.String())

		res = e.rawResult(c, m.id)
		require.Equal(t, ua.StatusBadArgumentsMissing, res.StatusCode, m.contract.String())
		require.Empty(t, res.InputArgumentResults, m.contract.String())
		res = e.rawResult(c, m.id, slices.Repeat([]*ua.Variant{ua.MustVariant(1.5)}, n+1)...)
		require.Equal(t, ua.StatusBadTooManyArguments, res.StatusCode, m.contract.String())
		require.Empty(t, res.InputArgumentResults, m.contract.String())
	}

	null := ua.NewTwoByteNodeID(0)
	for _, tc := range []struct {
		name   string
		c      int // 0: DiscoveryAdmin, 1: CertificateAuthorityAdmin
		method uint32
		args   []any
		want   []ua.StatusCode
	}{
		// One argument of a CertificateDirectoryType Method.
		{"StartSigningRequest", 1, gdsid.DirectoryStartSigningRequest,
			[]any{appID, null, null, "not a ByteString"},
			[]ua.StatusCode{ua.StatusOK, ua.StatusOK, ua.StatusOK, ua.StatusBadTypeMismatch}},
		{"StartNewKeyPairRequest", 1, gdsid.DirectoryStartNewKeyPairRequest,
			[]any{appID, null, null, "CN=x", []string{}, uint32(1), ""},
			[]ua.StatusCode{ua.StatusOK, ua.StatusOK, ua.StatusOK, ua.StatusOK, ua.StatusOK, ua.StatusBadTypeMismatch, ua.StatusOK}},
		{"FinishRequest", 1, gdsid.DirectoryFinishRequest,
			[]any{appID, "x"},
			[]ua.StatusCode{ua.StatusOK, ua.StatusBadTypeMismatch}},
		// An array where a scalar is declared.
		{"GetCertificates", 1, gdsid.DirectoryGetCertificates,
			[]any{[]*ua.NodeID{appID}, null},
			[]ua.StatusCode{ua.StatusBadTypeMismatch, ua.StatusOK}},
		// Two arguments of a DirectoryType Method.
		{"QueryApplications", 0, gdsid.DirectoryQueryApplications,
			[]any{uint32(0), "x", "", "", int32(0), "", []string{}},
			[]ua.StatusCode{ua.StatusOK, ua.StatusBadTypeMismatch, ua.StatusOK, ua.StatusOK, ua.StatusBadTypeMismatch, ua.StatusOK, ua.StatusOK}},
		// A scalar where an array is declared.
		{"QueryServers", 0, gdsid.DirectoryQueryServers,
			[]any{uint32(0), uint32(0), "", "", "", "x"},
			[]ua.StatusCode{ua.StatusOK, ua.StatusOK, ua.StatusOK, ua.StatusOK, ua.StatusOK, ua.StatusBadTypeMismatch}},
		// The ApplicationRecordDataType argument: an ExtensionObject the
		// handler checks.
		{"RegisterApplication null", 0, gdsid.DirectoryRegisterApplication,
			[]any{nil}, []ua.StatusCode{ua.StatusBadTypeMismatch}},
		{"RegisterApplication no record", 0, gdsid.DirectoryRegisterApplication,
			[]any{ua.NewExtensionObject(nil)}, []ua.StatusCode{ua.StatusBadTypeMismatch}},
		{"RegisterApplication Range", 0, gdsid.DirectoryRegisterApplication,
			[]any{ua.NewExtensionObject(&ua.Range{High: 1})}, []ua.StatusCode{ua.StatusBadTypeMismatch}},
		{"RegisterApplication undecodable", 0, gdsid.DirectoryRegisterApplication,
			[]any{e.badRecord()}, []ua.StatusCode{ua.StatusBadDecodingError}},
		{"UpdateApplication undecodable", 0, gdsid.DirectoryUpdateApplication,
			[]any{e.badRecord()}, []ua.StatusCode{ua.StatusBadDecodingError}},
	} {
		c := []*ua.Variant{}
		for _, a := range tc.args {
			if a == nil {
				c = append(c, &ua.Variant{})
				continue
			}
			c = append(c, ua.MustVariant(a))
		}
		cl := dir
		if tc.c == 1 {
			cl = ca
		}
		res := e.rawResult(cl, tc.method, c...)
		require.Equal(t, ua.StatusBadInvalidArgument, res.StatusCode, tc.name)
		require.Equal(t, tc.want, res.InputArgumentResults, tc.name)
		require.Empty(t, res.OutputArguments, tc.name)
	}

	// A Method result of the GDS keeps empty inputArgumentResults: an empty
	// ApplicationUri, or a null one (OPC 10000-6 §5.1.9), is
	// Bad_InvalidArgument of FindApplications (OPC 10000-12 §6.5.4).
	for _, v := range []*ua.Variant{ua.MustVariant(""), {}} {
		res := e.rawResult(dir, gdsid.DirectoryFindApplications, v)
		require.Equal(t, ua.StatusBadInvalidArgument, res.StatusCode)
		require.Empty(t, res.InputArgumentResults)
	}

	mu.Lock()
	require.Empty(t, writes, "no store write")
	mu.Unlock()
	after, err := e.store.Load(ctx)
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.Empty(t, e.gds.Requests(), "no request started")

	// The same Methods with valid arguments do write: the hook sees it.
	_, err = e.admin().RegisterApplication(ctx, record("urn:otfabric:test:arguments"))
	require.NoError(t, err)
	_, err = e.caAdmin().StartNewKeyPairRequest(ctx, appID, nil)
	require.NoError(t, err)
	mu.Lock()
	require.Contains(t, writes, "PutApplication")
	require.Contains(t, writes, "PutRequest")
	mu.Unlock()
}

// badRecord is an ExtensionObject of the encoding of the
// ApplicationRecordDataType whose body does not decode.
func (e *env) badRecord() *ua.ExtensionObject {
	return &ua.ExtensionObject{
		EncodingMask: ua.ExtensionObjectBinary,
		TypeID:       ua.NewExpandedNodeID(gds.ApplicationRecordEncodingID(e.gds.Namespace()), "", 0),
		Value:        []byte{1, 2, 3},
	}
}
