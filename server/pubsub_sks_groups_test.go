// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/pubsub"
	pubsubsec "github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uamethod"
)

var (
	addFolderID    = ns0(id.SecurityGroupFolderTypeAddSecurityGroupFolder)
	removeFolderID = ns0(id.SecurityGroupFolderTypeRemoveSecurityGroupFolder)
	invalidateID   = ns0(id.SecurityGroupTypeInvalidateKeys)
	rotateID       = ns0(id.SecurityGroupTypeForceKeyRotation)
)

func addFolder(t *testing.T, c *opcua.Client, parent *ua.NodeID, name string) *ua.NodeID {
	t.Helper()
	res := call(t, c, parent, addFolderID, name)
	require.Equal(t, ua.StatusOK, res.StatusCode)
	n, ok := res.OutputArguments[0].Value().(*ua.NodeID)
	require.True(t, ok)
	return n
}

// TestSKS_SecurityGroupFolders: AddSecurityGroupFolder and
// RemoveSecurityGroupFolder (OPC 10000-14 §8.5.4, §8.5.5) over a signed
// channel.
func TestSKS_SecurityGroupFolders(t *testing.T) {
	ks := newKeyService(t)
	s := startSKS(t, ks)
	alice := connect(t, s.url, basic256Sha256, ua.MessageSecurityModeSign, "alice")
	ctx := context.Background()

	methods := []string{folderAddID.String(), folderRemoveID.String(), addFolderID.String(), removeFolderID.String()}
	require.Subset(t, refs(t, alice, groupsID, id.HasComponent, ua.BrowseDirectionForward), methods[2:])
	plant := addFolder(t, alice, groupsID, "plant")
	require.Equal(t, []string{plant.String()}, refs(t, alice, groupsID, id.Organizes, ua.BrowseDirectionForward))
	require.Equal(t, []string{ns0(id.SecurityGroupFolderType).String()}, refs(t, alice, plant, id.HasTypeDefinition, ua.BrowseDirectionForward))
	require.ElementsMatch(t, methods, refs(t, alice, plant, id.HasComponent, ua.BrowseDirectionForward))
	bn, err := alice.Node(plant).BrowseName(ctx)
	require.NoError(t, err)
	require.Equal(t, "plant", bn.Name)
	nid, ok := s.sks.SecurityGroupFolderNodeID("plant")
	require.True(t, ok)
	require.Equal(t, plant, nid)

	// The same name in another folder, and with a separator.
	line := addFolder(t, alice, plant, "line/1 ä")
	addFolder(t, alice, plant, "plant")
	require.ElementsMatch(t, refs(t, alice, plant, id.Organizes, ua.BrowseDirectionForward), []string{
		line.String(), "ns=" + strings.Split(strings.TrimPrefix(plant.String(), "ns="), ";")[0] + ";s=SecurityGroupFolder/plant/plant",
	})
	require.Equal(t, ua.StatusBadBrowseNameDuplicated, call(t, alice, groupsID, addFolderID, "plant").StatusCode)
	for _, name := range []string{"", strings.Repeat("x", 513), "\xff"} {
		res := call(t, alice, groupsID, addFolderID, name)
		require.Equal(t, ua.StatusBadInvalidArgument, res.StatusCode, "%q", name)
		require.Equal(t, []ua.StatusCode{ua.StatusBadOutOfRange}, res.InputArgumentResults)
	}
	addFolder(t, alice, groupsID, strings.Repeat("x", 512))

	// Groups in the folders.
	add := func(folder *ua.NodeID, name string) *ua.NodeID {
		res := call(t, alice, folder, folderAddID, name, 1000.0, pubsubsec.PolicyURIAes128CTR, uint32(0), uint32(0))
		require.Equal(t, ua.StatusOK, res.StatusCode)
		return res.OutputArguments[1].Value().(*ua.NodeID)
	}
	g1, g2, g3 := add(plant, "g1"), add(line, "g2"), add(groupsID, "g3")
	cfg, ok := ks.SecurityGroup("g2")
	require.True(t, ok)
	require.Equal(t, []string{"plant", "line/1 ä"}, cfg.SecurityGroupFolder)

	// Only a folder of that folder is removed.
	for _, n := range []*ua.NodeID{g1, g3, groupsID, line, ua.NewStringNodeID(plant.Namespace(), "none")} {
		require.Equal(t, ua.StatusBadNodeIDUnknown, call(t, alice, groupsID, removeFolderID, n).StatusCode, n.String())
	}
	require.Equal(t, ua.StatusBadNodeIDUnknown, call(t, alice, plant, removeFolderID, plant).StatusCode)

	// "removes recursively all contained SecurityGroupType Objects and all
	// contained SecurityGroupFolderType Objects".
	require.Equal(t, ua.StatusOK, call(t, alice, groupsID, removeFolderID, plant).StatusCode)
	for _, n := range []*ua.NodeID{plant, line, g1, g2} {
		require.Nil(t, s.srv.Node(n), n.String())
	}
	require.NotNil(t, s.srv.Node(g3))
	_, ok = ks.SecurityGroup("g2")
	require.False(t, ok)
	_, ok = s.sks.SecurityGroupFolderNodeID("plant", "line/1 ä")
	require.False(t, ok)
	require.Len(t, refs(t, alice, groupsID, id.Organizes, ua.BrowseDirectionForward), 1)
	require.Equal(t, ua.StatusBadNodeIDUnknown, call(t, alice, groupsID, removeFolderID, plant).StatusCode)
	require.NotEqual(t, ua.StatusOK, call(t, alice, plant, addFolderID, "x").StatusCode, "its Methods are gone")

	// The typed calls, and the folder again, with a group of it.
	out, err := uamethod.CallSecurityGroupFolderTypeAddSecurityGroupFolder(ctx, alice, groupsID, nil,
		&uamethod.SecurityGroupFolderTypeAddSecurityGroupFolderInput{Name: "plant"})
	require.NoError(t, err)
	require.Equal(t, plant, out.SecurityGroupFolderNodeID)
	add(plant, "g1")
	require.NoError(t, uamethod.CallSecurityGroupFolderTypeRemoveSecurityGroupFolder(ctx, alice, groupsID, nil,
		&uamethod.SecurityGroupFolderTypeRemoveSecurityGroupFolderInput{SecurityGroupFolderNodeID: plant}))
	_, ok = ks.SecurityGroup("g1")
	require.False(t, ok)
}

// TestSKS_InvalidateAndRotate: InvalidateKeys and ForceKeyRotation (OPC
// 10000-14 §8.4.2, §8.4.3) over a signed channel.
func TestSKS_InvalidateAndRotate(t *testing.T) {
	ks := newKeyService(t) // sg1 with 2 future keys
	s := startSKS(t, ks)
	alice := connect(t, s.url, basic256Sha256, ua.MessageSecurityModeSign, "alice")
	sg, ok := s.sks.SecurityGroupNodeID("sg1")
	require.True(t, ok)
	require.ElementsMatch(t, []string{invalidateID.String(), rotateID.String()}, refs(t, alice, sg, id.HasComponent, ua.BrowseDirectionForward))

	require.NoError(t, uamethod.CallSecurityGroupTypeForceKeyRotation(context.Background(), alice, sg, nil))
	cur, err := ks.CurrentTokenID("sg1")
	require.NoError(t, err)
	require.Equal(t, uint32(2), cur)
	require.NoError(t, uamethod.CallSecurityGroupTypeInvalidateKeys(context.Background(), alice, sg, nil))
	cur, err = ks.CurrentTokenID("sg1")
	require.NoError(t, err)
	require.Equal(t, uint32(5), cur, "beyond the future keys 3 and 4")
	require.Equal(t, ua.StatusBadTooManyArguments, call(t, alice, sg, invalidateID, "x").StatusCode)

	// What a pull client gets.
	enc := connect(t, s.url, basic256Sha256, signAndEncrypt, "alice")
	res := call(t, enc, pubSubID, getKeysID, "sg1", uint32(2), uint32(0))
	require.Equal(t, ua.StatusOK, res.StatusCode)
	require.Equal(t, uint32(5), res.OutputArguments[1].Value(), "an unknown token: the oldest available")

	require.NoError(t, ks.RemoveSecurityGroup("sg1"))
	require.NotEqual(t, ua.StatusOK, call(t, alice, sg, invalidateID).StatusCode, "its Methods are gone")
}

// TestSKS_ConfigurationDenied: the channel and the Authorizer of the
// Methods of SecurityGroups and folders.
func TestSKS_ConfigurationDenied(t *testing.T) {
	type denial struct {
		ops   []pubsubsec.Operation
		group string // "": every one
	}
	var deny atomic.Pointer[denial]
	deny.Store(&denial{})
	ks := newKeyService(t, pubsubsec.WithAuthorizer(func(ctx context.Context, c *pubsubsec.Caller, op pubsubsec.Operation, g string) error {
		if d := deny.Load(); slices.Contains(d.ops, op) && (d.group == "" || g == d.group) {
			return ua.StatusBadUserAccessDenied
		}
		return pubsubsec.DefaultAuthorizer(ctx, c, op, g)
	}))
	for _, g := range []string{"a", "b"} {
		require.NoError(t, ks.AddSecurityGroup(pubsubsec.SecurityGroupConfig{
			SecurityGroupID: g, SecurityPolicyURI: pubsubsec.PolicyURIAes128CTR, KeyLifetime: time.Hour, SecurityGroupFolder: []string{"f"},
		}))
	}
	s := startSKS(t, ks)
	alice := connect(t, s.url, basic256Sha256, ua.MessageSecurityModeSign, "alice")
	plain := connect(t, s.url, ua.SecurityPolicyURINone, ua.MessageSecurityModeNone, "alice")
	anon := connect(t, s.url, basic256Sha256, signAndEncrypt, "")
	sg, _ := s.sks.SecurityGroupNodeID("sg1")
	f, _ := s.sks.SecurityGroupFolderNodeID("f")
	calls := map[string]func(c *opcua.Client) ua.StatusCode{
		"AddSecurityGroup": func(c *opcua.Client) ua.StatusCode {
			return call(t, c, f, folderAddID, "x", 1000.0, pubsubsec.PolicyURIAes128CTR, uint32(0), uint32(0)).StatusCode
		},
		"RemoveSecurityGroup": func(c *opcua.Client) ua.StatusCode { return call(t, c, groupsID, removeGroupID, sg).StatusCode },
		"RemoveSecurityGroup, another node": func(c *opcua.Client) ua.StatusCode {
			return call(t, c, groupsID, removeGroupID, f).StatusCode
		},
		"AddSecurityGroupFolder":    func(c *opcua.Client) ua.StatusCode { return call(t, c, groupsID, addFolderID, "x").StatusCode },
		"RemoveSecurityGroupFolder": func(c *opcua.Client) ua.StatusCode { return call(t, c, groupsID, removeFolderID, f).StatusCode },
		"InvalidateKeys":            func(c *opcua.Client) ua.StatusCode { return call(t, c, sg, invalidateID).StatusCode },
		"ForceKeyRotation":          func(c *opcua.Client) ua.StatusCode { return call(t, c, sg, rotateID).StatusCode },
	}
	deny.Store(&denial{ops: []pubsubsec.Operation{
		pubsubsec.OpAddSecurityGroup, pubsubsec.OpRemoveSecurityGroup, pubsubsec.OpConfigureSecurityGroupFolders,
		pubsubsec.OpInvalidateKeys, pubsubsec.OpForceKeyRotation,
	}})
	for name, fn := range calls {
		require.Equal(t, ua.StatusBadSecurityModeInsufficient, fn(plain), name)
		require.Equal(t, ua.StatusBadUserAccessDenied, fn(anon), name)
		require.Equal(t, ua.StatusBadUserAccessDenied, fn(alice), name)
	}

	// A folder with a SecurityGroup the caller must not remove stays, with
	// the others.
	deny.Store(&denial{ops: []pubsubsec.Operation{pubsubsec.OpRemoveSecurityGroup}, group: "b"})
	require.Equal(t, ua.StatusBadUserAccessDenied, call(t, alice, groupsID, removeFolderID, f).StatusCode)
	require.Len(t, ks.SecurityGroups(), 3)
	require.NotNil(t, s.srv.Node(f))
	cur, err := ks.CurrentTokenID("sg1")
	require.NoError(t, err)
	require.Equal(t, uint32(1), cur)
}

// pushTo calls SetSecurityKeys for the SecurityGroup gid.
func pushTo(t *testing.T, c *opcua.Client, gid string) ua.StatusCode {
	t.Helper()
	p := pubsubsec.Aes128CTR()
	return call(t, c, pubSubID, setKeysID, gid, p.URI(), uint32(1), make([]byte, p.KeyLength()), [][]byte{}, 0.0, 1000.0).StatusCode
}

func sksEndpoints(uris ...string) []*ua.EndpointDescription {
	eps := []*ua.EndpointDescription{nil, {}, {Server: &ua.ApplicationDescription{}}}
	for _, u := range uris {
		eps = append(eps, &ua.EndpointDescription{
			Server:       &ua.ApplicationDescription{ApplicationURI: u, ApplicationType: ua.ApplicationTypeClient},
			SecurityMode: signAndEncrypt,
		})
	}
	return eps
}

// TestSKS_SetSecurityKeysCaller: "The OPC UA Client calling this Method shall
// be the SKS application with the ApplicationUri that matches the
// ApplicationUri in the SecurityKeyServices parameter of the WriterGroup,
// ReaderGroup or DataSetReader objects using the SecurityGroupId" (OPC
// 10000-14 §9.1.3.3).
func TestSKS_SetSecurityKeysCaller(t *testing.T) {
	const sks, other = testpki.ClientAppURI, "urn:other"
	sign := ua.MessageSecurityModeSign
	wg := func(mode ua.MessageSecurityMode, gid string, eps []*ua.EndpointDescription) *ua.PubSubConnectionDataType {
		return &ua.PubSubConnectionDataType{WriterGroups: []*ua.WriterGroupDataType{nil, {SecurityMode: mode, SecurityGroupID: gid, SecurityKeyServices: eps}}}
	}
	rg := func(mode ua.MessageSecurityMode, gid string, eps []*ua.EndpointDescription, readers ...*ua.DataSetReaderDataType) *ua.PubSubConnectionDataType {
		return &ua.PubSubConnectionDataType{ReaderGroups: []*ua.ReaderGroupDataType{nil, {SecurityMode: mode, SecurityGroupID: gid, SecurityKeyServices: eps, DataSetReaders: append(readers, nil)}}}
	}
	reader := func(gid string, eps []*ua.EndpointDescription) *ua.DataSetReaderDataType {
		return &ua.DataSetReaderDataType{SecurityMode: sign, SecurityGroupID: gid, SecurityKeyServices: eps}
	}
	var cfg atomic.Pointer[ua.PubSubConfigurationDataType]
	s := startSKS(t, newKeyService(t), server.SKSConfiguration(cfg.Load))
	for _, g := range []string{"g", "h"} {
		s.rings.Add(pubsubsec.NewKeyRing(g, pubsubsec.Aes128CTR()))
	}
	alice := connect(t, s.url, basic256Sha256, signAndEncrypt, "alice")
	for _, c := range []struct {
		name string
		conn *ua.PubSubConnectionDataType
		want ua.StatusCode
	}{
		{"WriterGroup", wg(sign, "g", sksEndpoints(sks)), ua.StatusOK},
		{"WriterGroup, redundant SKS", wg(signAndEncrypt, "g", sksEndpoints(other, sks)), ua.StatusOK},
		{"WriterGroup, another SKS", wg(sign, "g", sksEndpoints(other)), ua.StatusBadUserAccessDenied},
		{"WriterGroup, no SKS", wg(sign, "g", sksEndpoints()), ua.StatusBadUserAccessDenied},
		{"WriterGroup, another group", wg(sign, "h", sksEndpoints(sks)), ua.StatusBadUserAccessDenied},
		{"WriterGroup, no security", wg(ua.MessageSecurityModeNone, "g", sksEndpoints(sks)), ua.StatusBadUserAccessDenied},
		{"ReaderGroup", rg(sign, "g", sksEndpoints(sks)), ua.StatusOK},
		{"DataSetReader", rg(sign, "h", sksEndpoints(other), reader("g", sksEndpoints(sks))), ua.StatusOK},
		{"DataSetReader, SKS of the group", rg(sign, "h", sksEndpoints(sks), reader("g", nil)), ua.StatusOK},
		{"DataSetReader, another SKS", rg(sign, "h", sksEndpoints(sks), reader("g", sksEndpoints(other))), ua.StatusBadUserAccessDenied},
		{"no connection", nil, ua.StatusBadUserAccessDenied},
	} {
		t.Run(c.name, func(t *testing.T) {
			cfg.Store(&ua.PubSubConfigurationDataType{Connections: []*ua.PubSubConnectionDataType{nil, c.conn}})
			require.Equal(t, c.want, pushTo(t, alice, "g"))
		})
	}
	cfg.Store(nil)
	require.Equal(t, ua.StatusBadUserAccessDenied, pushTo(t, alice, "g"), "no configuration")
	require.Equal(t, ua.StatusBadNotFound, pushTo(t, alice, "nope"))
	// The SKS is authorized as before.
	cfg.Store(&ua.PubSubConfigurationDataType{Connections: []*ua.PubSubConnectionDataType{wg(sign, "g", sksEndpoints(sks))}})
	anon := connect(t, s.url, basic256Sha256, signAndEncrypt, "")
	require.Equal(t, ua.StatusBadUserAccessDenied, pushTo(t, anon, "g"))
}

// TestSKS_SetSecurityKeysRuntime: the configuration is that of the PubSub
// runtime of the server.
func TestSKS_SetSecurityKeysRuntime(t *testing.T) {
	pki, err := testpki.Get()
	require.NoError(t, err)
	srv, err := server.New(
		server.EndPoint("localhost", 0),
		server.Certificate(pki.ServerCert),
		server.PrivateKey(pki.ServerKey),
		server.EnableSecurity(basic256Sha256, signAndEncrypt),
		testutil.TrustTestClients(),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous),
		testutil.AdminRoles(),
		server.WithPubSub(nil),
	)
	require.NoError(t, err)
	rings := &pubsubsec.KeyRings{}
	rings.Add(pubsubsec.NewKeyRing("g", pubsubsec.Aes128CTR()))
	require.NoError(t, srv.EnableSecurityKeyPush(rings, server.SKSAuthorizer(pubsubsec.AllowAll)))
	require.NoError(t, srv.Start(context.Background()))
	cleanup.Register(t, func() { _ = srv.Close() })
	c := connect(t, fmt.Sprintf("opc.tcp://localhost:%d", srv.Port()), basic256Sha256, signAndEncrypt, "")
	require.Equal(t, ua.StatusBadUserAccessDenied, pushTo(t, c, "g"))
	g := pubsub.Secure(pubsub.ReaderGroup("rg"), signAndEncrypt, "g")
	g.SecurityKeyServices = sksEndpoints(testpki.ClientAppURI)[3:]
	_, err = srv.PubSub().AddConnection(pubsub.AttachReaderGroups(pubsub.UDPConnection("c", pubsubUDPURL(t), uint16(1)), g))
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, pushTo(t, c, "g"))
}

// TestSKS_GroupChangedDuringCall: GetSecurityKeys gives the keys of the
// SecurityGroup that the decision was about (OPC 10000-14 §8.3.2). One that is
// replaced, modified or removed while the Authorizer decides gives none, on no
// channel.
func TestSKS_GroupChangedDuringCall(t *testing.T) {
	open := pubsubsec.SecurityGroupConfig{SecurityGroupID: "g", SecurityPolicyURI: pubsubsec.PolicyURIAes128CTR, KeyLifetime: time.Hour}
	strict := open
	strict.RolePermissions = []*ua.RolePermissionType{{RoleID: ua.RoleObserver.NodeID(), Permissions: ua.PermissionTypeCall}}
	var ks *pubsubsec.KeyService
	var meanwhile atomic.Pointer[func() error]
	nothing := func() error { return nil }
	meanwhile.Store(&nothing)
	ks = newKeyService(t, pubsubsec.WithAuthorizer(func(_ context.Context, _ *pubsubsec.Caller, op pubsubsec.Operation, _ string) error {
		if op != pubsubsec.OpGetSecurityKeys {
			return nil
		}
		return (*meanwhile.Load())()
	}))
	replaced := func(cfg pubsubsec.SecurityGroupConfig) func() error {
		return func() error {
			if err := ks.RemoveSecurityGroup("g"); err != nil {
				return err
			}
			return ks.AddSecurityGroup(cfg)
		}
	}
	g := newGuardsServerWith(t, ks)
	for _, ch := range []struct {
		name, profile, policy string
		mode                  ua.MessageSecurityMode
		encrypted             bool
	}{
		{"None", ua.TransportProfileUATCP, ua.SecurityPolicyURINone, ua.MessageSecurityModeNone, false},
		{"Sign", ua.TransportProfileUATCP, guardsFull, ua.MessageSecurityModeSign, false},
		{"SignAndEncrypt", ua.TransportProfileUATCP, guardsFull, signAndEncrypt, true},
		{"HTTPS", ua.TransportProfileHTTPS, guardsFull, ua.MessageSecurityModeSign, true},
	} {
		t.Run(ch.name, func(t *testing.T) {
			c := g.client(t, ch.profile, ch.policy, ch.mode)
			for _, tc := range []struct {
				name string
				do   func() error
				want ua.StatusCode
			}{
				{"as it is", nothing, ua.StatusOK},
				{"replaced by a stricter one", replaced(strict), ua.StatusBadUserAccessDenied},
				{"replaced by the same", replaced(open), ua.StatusBadUserAccessDenied},
				{"modified", func() error {
					_, err := ks.UpdateConfiguration(nil, pubsubsec.ConfigurationUpdate{ModifyGroups: []pubsubsec.SecurityGroupConfig{strict}})
					return err
				}, ua.StatusBadUserAccessDenied},
				{"removed", func() error { return ks.RemoveSecurityGroup("g") }, ua.StatusBadNotFound},
			} {
				meanwhile.Store(&nothing)
				_ = ks.RemoveSecurityGroup("g")
				require.NoError(t, ks.AddSecurityGroup(open))
				meanwhile.Store(&tc.do)
				want := tc.want
				if !ch.encrypted {
					want = ua.StatusBadSecurityModeInsufficient
				}
				res := callRaw(t, c, pubSubID, getKeysID, ua.MustVariant("g"), ua.MustVariant(uint32(0)), ua.MustVariant(uint32(0)))
				require.Equal(t, want, res.StatusCode, tc.name)
				require.Equal(t, want == ua.StatusOK, len(res.OutputArguments) > 0, tc.name)
			}
		})
	}
}
