// SPDX-License-Identifier: MIT

package gdsserver

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// TestHandlerArguments calls the Directory handlers with the arguments a
// handler can be given. The Call service checks the number of arguments
// and the arguments of the DataTypes of namespace 0 first (OPC 10000-4
// §5.12.2.2), so a handler answers what it did before the generated
// contracts: Bad_ArgumentsMissing for too few, Bad_TypeMismatch for an
// argument of another built-in type, and a null Variant of a NodeId,
// ByteString or String array argument is the null value (OPC 10000-6
// §5.1.9).
func TestHandlerArguments(t *testing.T) {
	t.Parallel()
	e := newEnv(t, Config{})
	g := e.gds
	ctx := ctxT(t)
	c := &caller{mc: &server.MethodCaller{
		SecurityMode: ua.MessageSecurityModeSignAndEncrypt,
		Roles:        []*ua.NodeID{ua.RoleAuthenticatedUser.NodeID(), g.DiscoveryAdminRole(), g.CertificateAuthorityAdminRole()},
	}}
	type handler = func(context.Context, *caller, []*ua.Variant) ([]*ua.Variant, ua.StatusCode)
	for _, tc := range []struct {
		name string
		h    handler
		n    int
		// null is the status for null Variants for all arguments.
		null ua.StatusCode
	}{
		{"FindApplications", g.findApplications, 1, ua.StatusBadTypeMismatch},
		{"RegisterApplication", g.registerApplication, 1, ua.StatusBadTypeMismatch},
		{"UpdateApplication", g.updateApplication, 1, ua.StatusBadTypeMismatch},
		{"UnregisterApplication", g.unregisterApplication, 1, ua.StatusBadNotFound},
		{"GetApplication", g.getApplication, 1, ua.StatusBadNotFound},
		{"QueryApplications", g.queryApplications, 7, ua.StatusBadTypeMismatch},
		{"QueryServers", g.queryServers, 6, ua.StatusBadTypeMismatch},
		{"StartSigningRequest", g.startSigningRequest, 4, ua.StatusBadNotFound},
		{"StartNewKeyPairRequest", g.startNewKeyPairRequest, 7, ua.StatusBadTypeMismatch},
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

		// No argument of the Directory is a Double.
		args := make([]*ua.Variant, tc.n)
		for i := range args {
			args[i] = ua.MustVariant(float64(1))
		}
		_, sc = tc.h(ctx, c, args)
		require.Equal(t, ua.StatusBadTypeMismatch, sc, tc.name)

		for i := range args {
			args[i] = &ua.Variant{}
		}
		_, sc = tc.h(ctx, c, args)
		require.Equal(t, tc.null, sc, tc.name)
		for i := range args {
			require.Nil(t, args[i].Value(), "%s: the arguments are not changed", tc.name)
		}
	}
}

// TestNullArgs: only the null Variants at the given positions are
// replaced, in a copy.
func TestNullArgs(t *testing.T) {
	t.Parallel()
	args := []*ua.Variant{{}, ua.MustVariant("x"), nil}
	out := nullArgs(args, map[int]any{0: nullStrings, 1: nullStrings, 2: nullStrings, 3: nullStrings})
	require.Len(t, out, 3)
	require.IsType(t, []string(nil), out[0].Value())
	require.Equal(t, "x", out[1].Value())
	require.Nil(t, out[2])
	require.Nil(t, args[0].Value())
}
