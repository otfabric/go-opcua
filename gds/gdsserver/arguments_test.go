// SPDX-License-Identifier: MIT

package gdsserver

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/gds"
	"github.com/otfabric/go-opcua/gds/gdsid"
	"github.com/otfabric/go-opcua/gds/gdsmethod"
	"github.com/otfabric/go-opcua/server"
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
	long := strings.Repeat("x", 4097)
	invalidRecord := func(id *ua.NodeID) *ua.ExtensionObject {
		rec := record("not a URI")
		if id != nil {
			rec = record("urn:otfabric:test:invalid")
			rec.ApplicationID, rec.ProductURI = id, ""
		}
		eo, err := gds.EncodeApplicationRecord(e.gds.Namespace(), rec)
		require.NoError(t, err)
		return eo
	}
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
		// The values the Methods do not accept (OPC 10000-12 §6.5, §7.9): an
		// empty ApplicationUri, or a null one (OPC 10000-6 §5.1.9), is "not a
		// valid URI", and so is a relative one.
		{"FindApplications empty", 0, gdsid.DirectoryFindApplications, []any{""}, wantOutOfRange(1, 0)},
		{"FindApplications null", 0, gdsid.DirectoryFindApplications, []any{nil}, wantOutOfRange(1, 0)},
		{"FindApplications relative", 0, gdsid.DirectoryFindApplications, []any{"x"}, wantOutOfRange(1, 0)},
		{"FindApplications long", 0, gdsid.DirectoryFindApplications, []any{"urn:" + strings.Repeat("x", 4096)}, wantOutOfRange(1, 0)},
		{"RegisterApplication record", 0, gdsid.DirectoryRegisterApplication, []any{invalidRecord(nil)}, wantOutOfRange(1, 0)},
		{"UpdateApplication record", 0, gdsid.DirectoryUpdateApplication, []any{invalidRecord(appID)}, wantOutOfRange(1, 0)},
		{"QueryApplications type", 0, gdsid.DirectoryQueryApplications,
			[]any{uint32(0), uint32(0), "", "", uint32(4), "", []string{}}, wantOutOfRange(7, 4)},
		{"QueryApplications patterns", 0, gdsid.DirectoryQueryApplications,
			[]any{uint32(0), uint32(0), "[a", long, uint32(0), "[b", []string{"NA", "DA"}}, wantOutOfRange(7, 2, 3, 5, 6)},
		{"QueryServers patterns", 0, gdsid.DirectoryQueryServers,
			[]any{uint32(0), uint32(0), "", "[a", "[b", []string{"NA", "DA"}}, wantOutOfRange(6, 3, 4, 5)},
		{"StartSigningRequest group", 1, gdsid.DirectoryStartSigningRequest, []any{appID, appID, null, []byte{1}}, wantOutOfRange(4, 1)},
		{"StartSigningRequest type", 1, gdsid.DirectoryStartSigningRequest, []any{appID, null, appID, []byte{1}}, wantOutOfRange(4, 2)},
		{"StartSigningRequest request", 1, gdsid.DirectoryStartSigningRequest, []any{appID, null, null, nil}, wantOutOfRange(4, 3)},
		{"StartNewKeyPairRequest group", 1, gdsid.DirectoryStartNewKeyPairRequest,
			[]any{appID, appID, null, "", []string{}, "", ""}, wantOutOfRange(7, 1)},
		{"StartNewKeyPairRequest format", 1, gdsid.DirectoryStartNewKeyPairRequest,
			[]any{appID, null, null, "", []string{}, "DER", ""}, wantOutOfRange(7, 5)},
		{"StartNewKeyPairRequest subject, domains and password", 1, gdsid.DirectoryStartNewKeyPairRequest,
			[]any{appID, null, null, "X=1", slices.Repeat([]string{"a"}, 33), "", long}, wantOutOfRange(7, 3, 4, 6)},
		{"StartNewKeyPairRequest long subject", 1, gdsid.DirectoryStartNewKeyPairRequest,
			[]any{appID, null, null, "CN=" + long, nil, nil, nil}, wantOutOfRange(7, 3)},
		{"StartNewKeyPairRequest domain", 1, gdsid.DirectoryStartNewKeyPairRequest,
			[]any{appID, null, null, "", []string{"*.x"}, "", ""}, wantOutOfRange(7, 4)},
		{"FinishRequest", 1, gdsid.DirectoryFinishRequest, []any{appID, nil}, wantOutOfRange(2, 1)},
		{"RevokeCertificate", 1, gdsid.DirectoryRevokeCertificate, []any{appID, nil}, wantOutOfRange(2, 1)},
		{"GetCertificates", 1, gdsid.DirectoryGetCertificates, []any{appID, appID}, wantOutOfRange(2, 1)},
		{"GetTrustList", 1, gdsid.DirectoryGetTrustList, []any{appID, appID}, wantOutOfRange(2, 1)},
		{"GetCertificateStatus group", 1, gdsid.DirectoryGetCertificateStatus, []any{appID, appID, null}, wantOutOfRange(3, 1)},
		{"GetCertificateStatus type", 1, gdsid.DirectoryGetCertificateStatus, []any{appID, null, appID}, wantOutOfRange(3, 2)},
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

// wantOutOfRange returns n inputArgumentResults, Bad_OutOfRange at the indexes,
// "an input argument is outside the acceptable range" (OPC 10000-4 §5.12.2.4,
// Table 62).
func wantOutOfRange(n int, indexes ...int) []ua.StatusCode {
	out := make([]ua.StatusCode, n)
	for _, i := range indexes {
		out[i] = ua.StatusBadOutOfRange
	}
	return out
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

// validArgs returns arguments of the declared types for every Method of
// the Directory that acts on the application app.
func (e *env) validArgs(app *ua.NodeID) map[uint32][]*ua.Variant {
	e.t.Helper()
	null := ua.NewTwoByteNodeID(0)
	rec := record("urn:otfabric:test:unauthorized")
	rec.ApplicationID = app
	eo, err := gds.EncodeApplicationRecord(e.gds.Namespace(), rec)
	require.NoError(e.t, err)
	out := map[uint32][]*ua.Variant{}
	for mid, args := range map[uint32][]any{
		gdsid.DirectoryFindApplications:       {"urn:x"},
		gdsid.DirectoryRegisterApplication:    {eo},
		gdsid.DirectoryUpdateApplication:      {eo},
		gdsid.DirectoryUnregisterApplication:  {app},
		gdsid.DirectoryGetApplication:         {app},
		gdsid.DirectoryQueryApplications:      {uint32(0), uint32(0), "", "", uint32(0), "", []string{}},
		gdsid.DirectoryQueryServers:           {uint32(0), uint32(0), "", "", "", []string{}},
		gdsid.DirectoryStartSigningRequest:    {app, null, null, []byte{1}},
		gdsid.DirectoryStartNewKeyPairRequest: {app, null, null, "", []string{}, "", ""},
		gdsid.DirectoryFinishRequest:          {app, null},
		gdsid.DirectoryRevokeCertificate:      {app, []byte{1}},
		gdsid.DirectoryGetCertificateGroups:   {app},
		gdsid.DirectoryGetCertificates:        {app, null},
		gdsid.DirectoryGetTrustList:           {app, null},
		gdsid.DirectoryGetCertificateStatus:   {app, null, null},
		gdsid.DirectoryCheckRevocationStatus:  {[]byte{1}},
	} {
		for _, a := range args {
			out[mid] = append(out[mid], ua.MustVariant(a))
		}
	}
	return out
}

// TestCall_InvalidArguments_Unauthorized: the Call service checks the
// arguments before the handler checks the privileges of the GDS, so a
// caller without them gets Bad_InvalidArgument for malformed arguments and
// the refusal for the others. The result of malformed arguments tells
// nothing of the Directory: it is the same for a registered application and
// for none, has no output, and no call changes the Directory.
func TestCall_InvalidArguments_Unauthorized(t *testing.T) {
	t.Parallel()
	e := newEnv(t, Config{})
	ctx := ctxT(t)
	appID, err := e.admin().RegisterApplication(ctx, record("urn:otfabric:test:other"))
	require.NoError(t, err)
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
	valid, unknown := e.validArgs(appID), e.validArgs(ua.NewGUIDNodeID(e.gds.Namespace(), "00000000-0000-0000-0000-000000000001"))
	// Methods any client may call, and GetApplication any authenticated
	// user (OPC 10000-12 §6.5.4, §6.5.9 to §6.5.11, §7.9.11).
	public := []uint32{gdsid.DirectoryFindApplications, gdsid.DirectoryQueryApplications, gdsid.DirectoryQueryServers}
	// Methods with AccessRestrictions in the NodeSet of the GDS: the Call
	// service refuses them over a channel without security before it looks
	// at the arguments.
	restricted := []uint32{
		gdsid.DirectoryRegisterApplication, gdsid.DirectoryUpdateApplication, gdsid.DirectoryUnregisterApplication,
		gdsid.DirectoryStartSigningRequest, gdsid.DirectoryStartNewKeyPairRequest, gdsid.DirectoryFinishRequest,
		gdsid.DirectoryRevokeCertificate, gdsid.DirectoryGetCertificateGroups, gdsid.DirectoryGetCertificates,
		gdsid.DirectoryGetTrustList, gdsid.DirectoryGetCertificateStatus,
	}
	// Methods whose RolePermissions grant Call to the CertificateAuthorityAdmin
	// only, which the Call service checks first.
	admins := []uint32{
		gdsid.DirectoryStartSigningRequest, gdsid.DirectoryStartNewKeyPairRequest, gdsid.DirectoryFinishRequest,
		gdsid.DirectoryRevokeCertificate, gdsid.DirectoryGetCertificateGroups, gdsid.DirectoryGetCertificates,
		gdsid.DirectoryGetTrustList, gdsid.DirectoryGetCertificateStatus,
	}

	for _, tc := range []struct {
		name   string
		c      dialOpts
		open   []uint32                 // Methods the caller may call
		status map[uint32]ua.StatusCode // other than Bad_UserAccessDenied
	}{
		{"user", dialOpts{user: userPlain}, append(slices.Clone(public), gdsid.DirectoryGetApplication, gdsid.DirectoryCheckRevocationStatus), nil},
		{"anonymous", dialOpts{}, append(slices.Clone(public), gdsid.DirectoryCheckRevocationStatus), nil},
		{"anonymous without security", dialOpts{mode: ua.MessageSecurityModeNone}, public, map[uint32]ua.StatusCode{
			gdsid.DirectoryCheckRevocationStatus: ua.StatusBadSecurityModeInsufficient,
		}},
	} {
		c := e.dial(tc.c)
		none := tc.c.mode == ua.MessageSecurityModeNone
		for _, m := range directoryMethods {
			name := tc.name + " " + m.contract.String()
			n := len(valid[m.id])
			require.Len(t, m.contract.InputArguments(), n, name)

			if refused := slices.Contains(admins, m.id); refused || none && slices.Contains(restricted, m.id) {
				want := ua.StatusBadSecurityModeInsufficient
				if refused {
					want = ua.StatusBadUserAccessDenied
				}
				for _, args := range [][]*ua.Variant{
					slices.Repeat([]*ua.Variant{ua.MustVariant(1.5)}, n),
					slices.Repeat([]*ua.Variant{ua.MustVariant(1.5)}, n+1),
					nil,
					valid[m.id],
				} {
					res := e.rawResult(c, m.id, args...)
					require.Equal(t, want, res.StatusCode, name)
					require.Empty(t, res.InputArgumentResults, name)
					require.Empty(t, res.OutputArguments, name)
				}
				continue
			}

			// Each argument of the wrong type in turn.
			for i := range n {
				want := statuses(n, ua.StatusOK)
				want[i] = ua.StatusBadTypeMismatch
				for _, args := range [][]*ua.Variant{slices.Clone(valid[m.id]), slices.Clone(unknown[m.id])} {
					args[i] = ua.MustVariant(1.5)
					res := e.rawResult(c, m.id, args...)
					require.Equal(t, ua.StatusBadInvalidArgument, res.StatusCode, "%s %d", name, i)
					require.Equal(t, want, res.InputArgumentResults, "%s %d", name, i)
					require.Empty(t, res.OutputArguments, "%s %d", name, i)
				}
			}
			res := e.rawResult(c, m.id, valid[m.id][1:]...)
			require.Equal(t, ua.StatusBadArgumentsMissing, res.StatusCode, name)
			res = e.rawResult(c, m.id, append(slices.Clone(valid[m.id]), ua.MustVariant(""))...)
			require.Equal(t, ua.StatusBadTooManyArguments, res.StatusCode, name)

			if slices.Contains(tc.open, m.id) {
				continue
			}
			want, ok := tc.status[m.id]
			if !ok {
				want = ua.StatusBadUserAccessDenied
			}
			for _, args := range [][]*ua.Variant{valid[m.id], unknown[m.id]} {
				res = e.rawResult(c, m.id, args...)
				require.Equal(t, want, res.StatusCode, name)
				require.Empty(t, res.InputArgumentResults, name)
				require.Empty(t, res.OutputArguments, name)
			}
		}
		// An undecodable record: the handler refuses it after the role.
		res := e.rawResult(c, gdsid.DirectoryRegisterApplication, ua.MustVariant(e.badRecord()))
		want := ua.StatusBadUserAccessDenied
		if none {
			want = ua.StatusBadSecurityModeInsufficient
		}
		require.Equal(t, want, res.StatusCode, tc.name)
		require.Empty(t, res.InputArgumentResults, tc.name)
	}

	mu.Lock()
	require.Empty(t, writes, "no store write")
	mu.Unlock()
	after, err := e.store.Load(ctx)
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.Empty(t, e.gds.Requests(), "no request started")
}

// denyCalls is an AccessController that refuses every Method.
type denyCalls struct{ server.DefaultAccessController }

func (denyCalls) CheckCall(context.Context, *server.Session, *ua.NodeID) ua.StatusCode {
	return ua.StatusBadUserAccessDenied
}

// TestCall_InvalidArguments_AccessController: the AccessController of the
// server comes before the arguments, for an administrator of the GDS too.
func TestCall_InvalidArguments_AccessController(t *testing.T) {
	t.Parallel()
	e := newEnv(t, Config{}, server.WithAccessController(denyCalls{}))
	c := e.dial(dialOpts{user: userDiscoveryAdmin})
	valid := e.validArgs(ua.NewTwoByteNodeID(0))
	for _, m := range directoryMethods {
		n := len(valid[m.id])
		for _, args := range [][]*ua.Variant{
			slices.Repeat([]*ua.Variant{ua.MustVariant(1.5)}, n),
			slices.Repeat([]*ua.Variant{ua.MustVariant(1.5)}, n+1),
			nil,
			valid[m.id],
		} {
			res := e.rawResult(c, m.id, args...)
			require.Equal(t, ua.StatusBadUserAccessDenied, res.StatusCode, m.contract.String())
			require.Empty(t, res.InputArgumentResults, m.contract.String())
			require.Empty(t, res.OutputArguments, m.contract.String())
		}
	}
}
