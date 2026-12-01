// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	pubsubsec "github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/ua"
)

// TestSKSGroupHandlers: called without the checks of the Call service, the
// handlers of SecurityGroups and folders check the channel, the arguments
// and the Object themselves (OPC 10000-14 §8.4, §8.5).
func TestSKSGroupHandlers(t *testing.T) {
	h, _ := newPushModel(t)
	none := ua.NewStringNodeID(9, "none")
	for name, c := range map[string]struct {
		f    MethodHandler
		args []*ua.Variant
	}{
		"AddSecurityGroup": {h.addSecurityGroup, []*ua.Variant{ua.MustVariant("g"), ua.MustVariant(1000.0), ua.MustVariant(pubsubsec.PolicyURIAes128CTR),
			ua.MustVariant(uint32(0)), ua.MustVariant(uint32(0))}},
		"RemoveSecurityGroup":       {h.removeSecurityGroup, []*ua.Variant{ua.MustVariant(none)}},
		"AddSecurityGroupFolder":    {h.addSecurityGroupFolder, []*ua.Variant{ua.MustVariant("f")}},
		"RemoveSecurityGroupFolder": {h.removeSecurityGroupFolder, []*ua.Variant{ua.MustVariant(none)}},
		"InvalidateKeys":            {h.invalidateKeys, nil},
		"ForceKeyRotation":          {h.forceKeyRotation, nil},
	} {
		t.Run(name, func(t *testing.T) {
			signed := pushCaller(ua.MessageSecurityModeSign)
			_, st := c.f(context.Background(), none, nil, c.args)
			require.Equal(t, ua.StatusBadSecurityModeInsufficient, st)
			_, st = c.f(pushCaller(ua.MessageSecurityModeNone), none, nil, c.args)
			require.Equal(t, ua.StatusBadSecurityModeInsufficient, st)
			_, st = c.f(signed, none, nil, c.args)
			require.Equal(t, ua.StatusBadNodeIDUnknown, st)
			if c.args == nil {
				return
			}
			_, st = c.f(signed, none, nil, nil)
			require.Equal(t, ua.StatusBadArgumentsMissing, st)
			bad := append([]*ua.Variant{ua.MustVariant(uint64(1))}, c.args[1:]...)
			_, st = c.f(signed, none, nil, bad)
			require.Equal(t, ua.StatusBadInvalidArgument, st)
		})
	}
}

// TestSKSRemoveFolders: a folder a SecurityGroup was added to meanwhile is
// not removed.
func TestSKSRemoveFolders(t *testing.T) {
	h, _ := newPushModel(t)
	require.NoError(t, h.ks.AddSecurityGroup(pubsubsec.SecurityGroupConfig{
		SecurityGroupID: "sg", SecurityPolicyURI: pubsubsec.PolicyURIAes256CTR, KeyLifetime: time.Hour, SecurityGroupFolder: []string{"a", "b"},
	}))
	require.False(t, h.removeFolders([]string{"a"}))
	require.Len(t, h.folders, 3)
	require.NoError(t, h.ks.RemoveSecurityGroup("sg"))
	require.Len(t, h.folders, 3, "a folder stays without its SecurityGroups")
	require.True(t, h.removeFolders([]string{"a"}))
	require.Len(t, h.folders, 1)
}

// TestSKSGroupRestrictions: the Methods of SecurityGroups and folders have
// the RolePermissions of SecurityGroups.AddSecurityGroup, those of
// SecurityKeyServerAdmin (OPC 10000-14 §8.8), on every Object.
func TestSKSGroupRestrictions(t *testing.T) {
	h, _ := newPushModel(t)
	for _, m := range securityGroupMethods {
		n := h.srv.Node(ua.NewNumericNodeID(0, m))
		require.Equal(t, uint16(ua.AccessRestrictionTypeSigningRequired), n.getAttr(ua.AttributeIDAccessRestrictions).Value.Value(), m)
		require.Len(t, n.rolePermissions, 1, m)
		require.Equal(t, ua.RoleSecurityKeyServerAdmin.NodeID().String(), n.rolePermissions[0].RoleID.String(), m)
	}
}

// TestSKSCallerWithoutConfiguration: a call that came from no client, or a
// server without a PubSub runtime, has no SKS.
func TestSKSCallerWithoutConfiguration(t *testing.T) {
	h, _ := newPushModel(t)
	require.Nil(t, h.srv.pubsubConfiguration())
	require.Empty(t, securityKeyServer(context.Background(), []string{"urn:sks"}))
}

// TestSKSGetSecurityKeys_Object: the RolePermissions of the Object of the
// SecurityGroup are those at the end of the call (OPC 10000-14 §8.3.2), also
// where the Authorizer sees them change or the Object go.
func TestSKSGetSecurityKeys_Object(t *testing.T) {
	var h *SecurityKeyService
	meanwhile := func() {}
	ks := pubsubsec.NewKeyService(pubsubsec.WithAuthorizer(func(context.Context, *pubsubsec.Caller, pubsubsec.Operation, string) error {
		meanwhile()
		return nil
	}))
	srv, err := New(EndPoint("localhost", 0))
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = srv.Close() })
	h, err = srv.EnableSecurityKeyService(ks)
	require.NoError(t, err)
	require.NoError(t, ks.AddSecurityGroup(pubsubsec.SecurityGroupConfig{SecurityGroupID: "g", SecurityPolicyURI: pubsubsec.PolicyURIAes128CTR, KeyLifetime: time.Hour}))
	get := func() ua.StatusCode {
		out, sc := h.getSecurityKeys(pushCaller(ua.MessageSecurityModeSignAndEncrypt), nil, nil,
			[]*ua.Variant{ua.MustVariant("g"), ua.MustVariant(uint32(0)), ua.MustVariant(uint32(0))})
		require.Equal(t, sc == ua.StatusOK, out != nil)
		return sc
	}
	require.Equal(t, ua.StatusOK, get())
	nid, ok := h.SecurityGroupNodeID("g")
	require.True(t, ok)
	restrict := func(role *ua.NodeID) {
		require.NoError(t, srv.Node(nid).SetAttribute(ua.AttributeIDRolePermissions, &ua.DataValue{Value: ua.MustVariant([]*ua.ExtensionObject{
			ua.NewExtensionObject(&ua.RolePermissionType{RoleID: role, Permissions: ua.PermissionTypeCall}),
		})}))
	}
	meanwhile = func() { restrict(ua.RoleSecurityAdmin.NodeID()) }
	require.Equal(t, ua.StatusBadUserAccessDenied, get(), "stricter meanwhile")
	meanwhile = func() { restrict(ua.RoleAnonymous.NodeID()) }
	require.Equal(t, ua.StatusBadUserAccessDenied, get(), "stricter before")
	meanwhile = func() { h.removeGroupNode("g") }
	require.NoError(t, srv.Node(nid).SetAttribute(ua.AttributeIDRolePermissions, &ua.DataValue{Value: ua.MustVariant([]*ua.ExtensionObject{})}))
	require.Equal(t, ua.StatusBadNotFound, get(), "removed meanwhile")
}
