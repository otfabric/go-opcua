// SPDX-License-Identifier: MIT

package security

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

// TestAuthorizeOwnedCaller: the Authorizer gets a copy of the Caller; what it
// changes there is not what the RolePermissions of the SecurityGroup are
// checked with afterwards.
func TestAuthorizeOwnedCaller(t *testing.T) {
	line1 := ua.NewStringNodeID(7, "Line1")
	ks := NewKeyService(WithAuthorizer(func(_ context.Context, c *Caller, _ Operation, _ string) error {
		c.Roles = append(c.Roles, line1)
		for _, r := range c.Roles {
			*r = *line1
		}
		_ = c.SessionID.SetIntID(9)
		c.Identity.(*ua.UserNameIdentityToken).Password[0] = 'x'
		c.SecurityMode = ua.MessageSecurityModeNone
		return nil
	}))
	require.NoError(t, ks.AddSecurityGroup(SecurityGroupConfig{SecurityGroupID: "g", SecurityPolicyURI: PolicyURIAes256CTR, KeyLifetime: 1 << 40,
		RolePermissions: []*ua.RolePermissionType{{RoleID: line1, Permissions: ua.PermissionTypeCall}}}))
	other := ua.NewStringNodeID(7, "Other")
	c := &Caller{
		SecurityMode: ua.MessageSecurityModeSignAndEncrypt,
		SessionID:    ua.NewNumericNodeID(1, 1),
		Identity:     &ua.UserNameIdentityToken{UserName: "u", Password: []byte("secret")},
		Roles:        []*ua.NodeID{other},
	}
	r, err := ks.AuthorizedSecurityKeys(context.Background(), c, "g", 0, 1)
	require.ErrorIs(t, err, ua.StatusBadUserAccessDenied)
	require.Nil(t, r)
	require.Equal(t, []*ua.NodeID{ua.NewStringNodeID(7, "Other")}, c.Roles)
	require.Equal(t, ua.NewNumericNodeID(1, 1), c.SessionID)
	require.Equal(t, []byte("secret"), c.Identity.(*ua.UserNameIdentityToken).Password)
	require.Equal(t, ua.MessageSecurityModeSignAndEncrypt, c.SecurityMode)

	// A Caller without a SessionID or Roles.
	cp := (&Caller{}).snapshot()
	require.Nil(t, cp.SessionID)
	require.Nil(t, cp.Roles)
	require.Equal(t, []*ua.NodeID{nil}, (&Caller{Roles: []*ua.NodeID{nil}}).snapshot().Roles)
}

// TestAuthorizeNotBad: an Authorizer error that is a StatusCode without the Bad
// bit refuses with Bad_UserAccessDenied; other errors are returned as they are.
func TestAuthorizeNotBad(t *testing.T) {
	c := &Caller{SecurityMode: ua.MessageSecurityModeSignAndEncrypt}
	ctx := context.Background()
	for _, st := range []ua.StatusCode{ua.StatusOK, ua.StatusGoodCompletesAsynchronously, ua.StatusUncertain} {
		err := Authorize(ctx, func(context.Context, *Caller, Operation, string) error { return st }, c, OpGetSecurityKeys, "g")
		require.ErrorIs(t, err, ua.StatusBadUserAccessDenied, st)
		wrapped := Authorize(ctx, func(context.Context, *Caller, Operation, string) error { return fmt.Errorf("x: %w", st) }, c, OpGetSecurityKeys, "g")
		require.ErrorIs(t, wrapped, ua.StatusBadUserAccessDenied, st)
	}
	require.ErrorIs(t, Authorize(ctx, func(context.Context, *Caller, Operation, string) error { return ua.StatusBadLocked }, c, OpGetSecurityKeys, "g"), ua.StatusBadLocked)
	plain := errors.New("refused")
	require.ErrorIs(t, Authorize(ctx, func(context.Context, *Caller, Operation, string) error { return plain }, c, OpGetSecurityKeys, "g"), plain)
	require.NoError(t, Authorize(ctx, func(context.Context, *Caller, Operation, string) error { return nil }, c, OpGetSecurityKeys, "g"))
}
