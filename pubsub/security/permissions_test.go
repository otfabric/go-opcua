// SPDX-License-Identifier: MIT

package security

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

func perm(role uint32, p ua.PermissionType) *ua.RolePermissionType {
	return &ua.RolePermissionType{RoleID: ua.NewNumericNodeID(0, role), Permissions: p}
}

func property(name string, v any) *ua.KeyValuePair {
	return &ua.KeyValuePair{Key: &ua.QualifiedName{Name: name}, Value: ua.MustVariant(v)}
}

// TestRolePermissions: the caller of GetSecurityKeys needs a role with the
// Call Permission of the RolePermissions, if there are any, next to the
// Authorizer (OPC 10000-14 §8.3.2); other operations do not.
func TestRolePermissions(t *testing.T) {
	ctx := context.Background()
	caller := func(roles ...uint32) *Caller {
		c := &Caller{SecurityMode: ua.MessageSecurityModeSignAndEncrypt}
		for _, r := range roles {
			c.Roles = append(c.Roles, ua.NewNumericNodeID(0, r))
		}
		return c
	}
	call, browse := ua.PermissionTypeCall, ua.PermissionTypeBrowse
	for name, tc := range map[string]struct {
		perms []*ua.RolePermissionType
		roles []uint32
		want  error
	}{
		"none":            {nil, []uint32{1}, nil},
		"empty":           {[]*ua.RolePermissionType{}, nil, nil},
		"call":            {[]*ua.RolePermissionType{perm(1, browse), perm(2, browse|call)}, []uint32{3, 2}, nil},
		"not call":        {[]*ua.RolePermissionType{perm(1, browse)}, []uint32{1}, ua.StatusBadUserAccessDenied},
		"other role":      {[]*ua.RolePermissionType{perm(1, call)}, []uint32{2}, ua.StatusBadUserAccessDenied},
		"no role":         {[]*ua.RolePermissionType{perm(1, call)}, nil, ua.StatusBadUserAccessDenied},
		"the other entry": {[]*ua.RolePermissionType{perm(1, call), perm(2, 0)}, []uint32{2}, ua.StatusBadUserAccessDenied},
	} {
		ks := NewKeyService(WithAuthorizer(AllowAll))
		g := storeGroup("a", 1)
		g.RolePermissions = tc.perms
		require.NoError(t, ks.AddSecurityGroup(g))
		require.Equal(t, tc.want, ks.Authorize(ctx, caller(tc.roles...), OpGetSecurityKeys, "a"), name)
		require.NoError(t, ks.Authorize(ctx, caller(), OpGetSecurityGroup, "a"), name)
	}
	// They do not give what the Authorizer and the channel do not.
	ks := NewKeyService() // DefaultAuthorizer
	g := storeGroup("a", 1)
	g.RolePermissions = []*ua.RolePermissionType{perm(1, call)}
	require.NoError(t, ks.AddSecurityGroup(g))
	require.Equal(t, ua.StatusBadUserAccessDenied, ks.Authorize(ctx, caller(1), OpGetSecurityKeys, "a"))
	require.Equal(t, ua.StatusBadSecurityModeInsufficient, ks.Authorize(ctx, nil, OpGetSecurityKeys, "a"))
}

// TestCheckPermissionsAndProperties: what is refused.
func TestCheckPermissionsAndProperties(t *testing.T) {
	for name, change := range map[string]func(*SecurityGroupConfig){
		"nil permission": func(g *SecurityGroupConfig) { g.RolePermissions = []*ua.RolePermissionType{nil} },
		"nil role":       func(g *SecurityGroupConfig) { g.RolePermissions = []*ua.RolePermissionType{{}} },
		"null role":      func(g *SecurityGroupConfig) { g.RolePermissions = []*ua.RolePermissionType{perm(0, 1)} },
		"nil property":   func(g *SecurityGroupConfig) { g.GroupProperties = []*ua.KeyValuePair{nil} },
		"no key":         func(g *SecurityGroupConfig) { g.GroupProperties = []*ua.KeyValuePair{{}} },
		"empty key":      func(g *SecurityGroupConfig) { g.GroupProperties = []*ua.KeyValuePair{property("", 1.0)} },
		"value": func(g *SecurityGroupConfig) {
			g.GroupProperties = []*ua.KeyValuePair{property("k", ua.NewExtensionObject(&struct{ C chan int }{}))}
		},
	} {
		g := storeGroup("a", 1)
		change(&g)
		require.ErrorIs(t, CheckSecurityGroup(g), ua.StatusBadInvalidArgument, name)
	}
	g := storeGroup("a", 1)
	g.GroupProperties = []*ua.KeyValuePair{{Key: &ua.QualifiedName{Name: "k"}}, property("k", nil)}
	require.NoError(t, CheckSecurityGroup(g))

	target := pushTestTarget("urn:t")
	target.Properties = []*ua.KeyValuePair{nil}
	require.ErrorIs(t, target.check(nil), ua.StatusBadInvalidArgument)
}

// TestUpdateConfiguration_Properties: a modification of the RolePermissions and
// properties keeps the keys; its undo brings the others back, unless they were
// modified again.
func TestUpdateConfiguration_Properties(t *testing.T) {
	r := newUpdateRig(t, 1)
	group := func(perms []*ua.RolePermissionType, props ...*ua.KeyValuePair) ConfigurationUpdate {
		g, ok := r.ks.SecurityGroup("a")
		require.True(t, ok)
		g.RolePermissions, g.GroupProperties = perms, props
		return ConfigurationUpdate{ModifyGroups: []SecurityGroupConfig{g}}
	}
	target := func(props ...*ua.KeyValuePair) ConfigurationUpdate {
		x := pushTestTarget("urn:t")
		x.Properties = props
		return ConfigurationUpdate{ModifyTargets: []StoredTarget{{PushTarget: x, SecurityGroups: []string{"a"}}}}
	}
	keys := func() *SecurityKeys {
		k, err := r.ks.GetSecurityKeys("a", 0, 9)
		require.NoError(t, err)
		return k
	}
	before := keys()
	undo, err := r.ks.UpdateConfiguration(r.p, group([]*ua.RolePermissionType{perm(1, 1)}, property("k", "v")))
	require.NoError(t, err)
	require.Equal(t, before, keys())
	g, _ := r.ks.SecurityGroup("a")
	require.Len(t, g.RolePermissions, 1)
	require.Len(t, g.GroupProperties, 1)
	require.NoError(t, undo())
	require.Equal(t, before, keys())
	g, _ = r.ks.SecurityGroup("a")
	require.Empty(t, g.RolePermissions)
	require.Empty(t, g.GroupProperties)

	for name, u := range map[string][2]ConfigurationUpdate{
		"permissions": {group([]*ua.RolePermissionType{perm(1, 1)}), group([]*ua.RolePermissionType{perm(1, 2)})},
		"properties":  {group(nil, property("k", "v")), group(nil, property("k", "w"))},
		"target":      {target(property("k", "v")), target(property("k", "w"))},
	} {
		undo, err := r.ks.UpdateConfiguration(r.p, u[0])
		require.NoError(t, err, name)
		_, err = r.ks.UpdateConfiguration(r.p, u[1])
		require.NoError(t, err, name)
		require.ErrorIs(t, undo(), ErrConfigurationChanged, name)
	}
	s, ok := r.p.PushTarget("urn:t")
	require.True(t, ok)
	require.Equal(t, "w", s.Properties[0].Value.Value())
}
