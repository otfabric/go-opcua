// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/pubsub/remote"
	pubsubsec "github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/pubsub/sksstore"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx/fxstore"
)

// TestPubSubConfigurationSKS_Permissions: the RolePermissions and
// GroupProperties of a SecurityGroup and the PushTargetProperties of a
// PubSubKeyPushTarget in the PubSubConfiguration file (OPC 10000-14 §6.2.12.2,
// §6.2.12.3), the RolePermissions for GetSecurityKeys (§8.3.2), and all of them
// after a restart.
func TestPubSubConfigurationSKS_Permissions(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	backend := &fxstore.MemoryStore{}
	var st *sksstore.Store
	start := func() *cfgSKS {
		t.Helper()
		var err error
		st, err = sksstore.Open(ctx, backend, sksstore.Options{Owner: "urn:sks", Namespaces: func() []string {
			return []string{"http://opcfoundation.org/UA/", "urn:vendor"}
		}})
		require.NoError(t, err)
		ks, err := pubsubsec.OpenKeyService(ctx, st)
		require.NoError(t, err)
		return startCfgSKS(t, ks, pubsubsec.KeyPusherConfig{Store: st})
	}
	s := start()
	r := s.remote(t, signAndEncrypt, "alice")
	update := func(op ua.PubSubConfigurationRefMask, g *ua.SecurityGroupDataType, x *ua.PubSubKeyPushTargetDataType) {
		t.Helper()
		res := updateResult(t, r, &ua.PubSubConfiguration2DataType{
			SecurityGroups: []*ua.SecurityGroupDataType{g}, PubSubKeyPushTargets: []*ua.PubSubKeyPushTargetDataType{x},
		}, true, remote.Ref(op|refSG, 0, 0, 0, 0), remote.Ref(op|refTarget, 0, 0, 0, 0))
		require.True(t, res.ChangesApplied)
	}
	get := func(user string) ua.StatusCode {
		t.Helper()
		c := connect(t, s.url, basic256Sha256, signAndEncrypt, user)
		return call(t, c, pubSubID, getKeysID, "g", uint32(0), uint32(0)).StatusCode
	}
	read := func() (*ua.SecurityGroupDataType, *ua.PubSubKeyPushTargetDataType) {
		t.Helper()
		cfg, err := s.remote(t, signAndEncrypt, "alice").ReadConfiguration(ctx)
		require.NoError(t, err)
		require.Len(t, cfg.SecurityGroups, 1)
		require.Len(t, cfg.PubSubKeyPushTargets, 1)
		return cfg.SecurityGroups[0], cfg.PubSubKeyPushTargets[0]
	}
	held := func() []string {
		t.Helper()
		g, ok := s.ks.SecurityGroup("g")
		require.True(t, ok)
		var names []string
		for _, p := range g.GroupProperties {
			names = append(names, p.Key.Name)
		}
		return names
	}

	g, x := fileGroup("g"), fileTarget("urn:t", "g")
	update(refAdd, g, x)
	require.Equal(t, ua.StatusOK, get("bob"))

	g.RolePermissions = []*ua.RolePermissionType{{RoleID: ua.RoleSecurityAdmin.NodeID(), Permissions: ua.PermissionTypeCall}}
	vendor := &ua.KeyValuePair{Key: &ua.QualifiedName{NamespaceIndex: 1, Name: "line"}, Value: ua.MustVariant(int32(7))}
	g.GroupProperties = []*ua.KeyValuePair{vendor, kvPair("Password", "pw")}
	x.PushTargetProperties = []*ua.KeyValuePair{vendor}
	update(refModify, g, x)
	require.Equal(t, ua.StatusBadUserAccessDenied, get("bob"))
	require.Equal(t, ua.StatusOK, get("alice"))

	// A credential is not in the file, and stays when that is written back.
	g, x = read()
	require.Equal(t, []*ua.KeyValuePair{vendor}, g.GroupProperties)
	require.Equal(t, []*ua.KeyValuePair{vendor}, x.PushTargetProperties)
	require.Len(t, g.RolePermissions, 1)
	update(refModify, g, x)
	require.Equal(t, []string{"line", "Password"}, held())

	require.NoError(t, s.srv.Close())
	require.NoError(t, s.p.Close())
	require.NoError(t, st.Close())
	s = start()
	cleanup.Register(t, func() { _ = st.Close() })
	r = s.remote(t, signAndEncrypt, "alice")
	require.Equal(t, ua.StatusBadUserAccessDenied, get("bob"))
	require.Equal(t, []string{"line", "Password"}, held())
	g, x = read()
	require.Equal(t, []*ua.KeyValuePair{vendor}, x.PushTargetProperties)

	// The file replaces the others, and a null value deletes a credential.
	g.RolePermissions, g.GroupProperties = nil, []*ua.KeyValuePair{kvPair("Password", nil)}
	update(refModify, g, x)
	require.Empty(t, held())
	require.Equal(t, ua.StatusOK, get("bob"))
	g.GroupProperties = []*ua.KeyValuePair{kvPair("Password", "new"), kvPair("Password2", "pw")}
	update(refModify, g, x)
	g.GroupProperties = []*ua.KeyValuePair{kvPair("Password", "newer")}
	update(refModify, g, x)
	require.Equal(t, []string{"Password", "Password2"}, held())
}
