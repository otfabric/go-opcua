// SPDX-License-Identifier: MIT

package gdsserver

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/methodargs"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// TestHandlerArguments calls the Directory handlers directly, without the
// checks of the Call service (TestCall_InvalidArguments makes the calls
// over the wire): Bad_ArgumentsMissing for too few arguments,
// Bad_InvalidArgument for an argument of another built-in type (OPC
// 10000-4 §5.12.2.4, Table 61), and a null Variant of a NodeId,
// ByteString, String or String array argument is the null value (OPC
// 10000-6 §5.1.9).
func TestHandlerArguments(t *testing.T) {
	t.Parallel()
	e := newEnv(t, Config{})
	g := e.gds
	ctx := ctxT(t)
	c := newCaller(ctx, &server.MethodCaller{
		SecurityMode: ua.MessageSecurityModeSignAndEncrypt,
		Roles:        []*ua.NodeID{ua.RoleAuthenticatedUser.NodeID(), g.DiscoveryAdminRole(), g.CertificateAuthorityAdminRole()},
	})
	type handler = func(context.Context, *caller, []*ua.Variant) ([]*ua.Variant, ua.StatusCode)
	for _, tc := range []struct {
		name string
		h    handler
		n    int
		// null is the status for null Variants for all arguments:
		// Bad_InvalidArgument for a null record, an empty ApplicationUri
		// and a null UInt32, Bad_NotFound for a null ApplicationId.
		null ua.StatusCode
	}{
		{"FindApplications", g.findApplications, 1, ua.StatusBadInvalidArgument},
		{"RegisterApplication", g.registerApplication, 1, ua.StatusBadInvalidArgument},
		{"UpdateApplication", g.updateApplication, 1, ua.StatusBadInvalidArgument},
		{"UnregisterApplication", g.unregisterApplication, 1, ua.StatusBadNotFound},
		{"GetApplication", g.getApplication, 1, ua.StatusBadNotFound},
		{"QueryApplications", g.queryApplications, 7, ua.StatusBadInvalidArgument},
		{"QueryServers", g.queryServers, 6, ua.StatusBadInvalidArgument},
		{"StartSigningRequest", g.startSigningRequest, 4, ua.StatusBadNotFound},
		{"StartNewKeyPairRequest", g.startNewKeyPairRequest, 7, ua.StatusBadNotFound},
		{"FinishRequest", g.finishRequest, 2, ua.StatusBadNotFound},
		{"RevokeCertificate", g.revokeCertificate, 2, ua.StatusBadNotFound},
		{"GetCertificateGroups", g.getCertificateGroups, 1, ua.StatusBadNotFound},
		{"GetCertificates", g.getCertificates, 2, ua.StatusBadNotFound},
		{"GetTrustList", g.getTrustList, 2, ua.StatusBadNotFound},
		{"GetCertificateStatus", g.getCertificateStatus, 3, ua.StatusBadNotFound},
		{"CheckRevocationStatus", g.checkRevocationStatus, 1, ua.StatusOK},
	} {
		_, sc := tc.h(ctx, c, nil)
		require.Equal(t, ua.StatusBadArgumentsMissing, sc, tc.name)

		// No argument of the Directory is a Double: every one is named.
		args := make([]*ua.Variant, tc.n)
		for i := range args {
			args[i] = ua.MustVariant(float64(1))
		}
		r := &methodargs.Results{N: tc.n}
		_, sc = tc.h(methodargs.With(ctx, r), c, args)
		require.Equal(t, ua.StatusBadInvalidArgument, sc, tc.name)
		require.Equal(t, statuses(tc.n, ua.StatusBadTypeMismatch), r.Codes, tc.name)

		for i := range args {
			args[i] = &ua.Variant{}
		}
		_, sc = tc.h(ctx, c, args)
		require.Equal(t, tc.null, sc, tc.name)
		for i := range args {
			require.Nil(t, args[i].Value(), "%s: the arguments are not changed", tc.name)
		}
		// Nor does a handler need the Variants.
		_, sc = tc.h(ctx, c, make([]*ua.Variant, tc.n))
		require.Equal(t, tc.null, sc, tc.name)
	}
}
