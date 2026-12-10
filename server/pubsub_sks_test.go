// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	pubsubsec "github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

var (
	pubSubID        = ua.NewNumericNodeID(0, id.PublishSubscribe)
	getKeysID       = ua.NewNumericNodeID(0, id.PublishSubscribeGetSecurityKeys)
	setKeysID       = ua.NewNumericNodeID(0, id.PublishSubscribeSetSecurityKeys)
	getGroupID      = ua.NewNumericNodeID(0, id.PublishSubscribeGetSecurityGroup)
	groupsID        = ua.NewNumericNodeID(0, id.PublishSubscribeSecurityGroups)
	addGroupID      = ua.NewNumericNodeID(0, id.PublishSubscribeSecurityGroupsAddSecurityGroup)
	removeGroupID   = ua.NewNumericNodeID(0, id.PublishSubscribeSecurityGroupsRemoveSecurityGroup)
	folderAddID     = ua.NewNumericNodeID(0, id.SecurityGroupFolderTypeAddSecurityGroup)
	folderRemoveID  = ua.NewNumericNodeID(0, id.SecurityGroupFolderTypeRemoveSecurityGroup)
	basic256Sha256  = ua.SecurityPolicyURIBasic256Sha256
	signAndEncrypt  = ua.MessageSecurityModeSignAndEncrypt
	testUsers       = map[string]string{"alice": "alice-pw", "bob": "bob-pw"}
	errUnknownLogin = errors.New("unknown user")
)

type sksServer struct {
	srv   *server.Server
	url   string
	sks   *server.SecurityKeyService
	rings *pubsubsec.KeyRings
}

// startSKS starts a server with None, Basic256Sha256 Sign and SignAndEncrypt
// endpoints, anonymous and user name login, the KeyService ks and a push
// target for the rings.
func startSKS(t *testing.T, ks *pubsubsec.KeyService, pushOpts ...server.SKSOption) *sksServer {
	t.Helper()
	return startSKSWith(t, ks, nil, pushOpts...)
}

// startSKSWith is startSKS with options of EnableSecurityKeyService.
func startSKSWith(t *testing.T, ks *pubsubsec.KeyService, sksOpts []server.SKSOption, pushOpts ...server.SKSOption) *sksServer {
	t.Helper()
	return startSKSServer(t, ks, nil, sksOpts, pushOpts...)
}

// startSKSServer is startSKSWith with options of the server.
func startSKSServer(t *testing.T, ks *pubsubsec.KeyService, srvOpts []server.Option, sksOpts []server.SKSOption, pushOpts ...server.SKSOption) *sksServer {
	t.Helper()
	p, err := testpki.Get()
	require.NoError(t, err)
	srv, err := server.New(append([]server.Option{
		// The clients all connect from 127.0.0.1, one source: the share of a
		// source has tests of its own in server/.
		server.WithMaxSessionsPerSource(99), server.WithMaxConnectionsPerSource(999),
		server.EndPoint("localhost", 0),
		server.Certificate(p.ServerCert),
		server.PrivateKey(p.ServerKey),
		server.InsecureNoSecurity(),
		server.EnableSecurity(basic256Sha256, ua.MessageSecurityModeSign),
		server.EnableSecurity(basic256Sha256, signAndEncrypt),
		testutil.TrustTestClients(),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous),
		server.EnableAuthMode(ua.UserTokenTypeUserName),
		server.AllowUsernameOnNone(),
		server.WithUsernameValidator(func(user, pass string) error {
			if want, ok := testUsers[user]; ok && want == pass {
				return nil
			}
			return errUnknownLogin
		}),
		server.WithRoleMapper(func(tok ua.IdentityToken) []*ua.NodeID {
			if u, ok := tok.(*ua.UserNameIdentityToken); ok && u.UserName == "alice" {
				return []*ua.NodeID{ua.RoleSecurityAdmin.NodeID(), ua.RoleConfigureAdmin.NodeID(), ua.RoleSecurityKeyServerAdmin.NodeID()}
			}
			return server.DefaultRoleMapper(tok)
		}),
	}, srvOpts...)...)
	require.NoError(t, err)
	h, err := srv.EnableSecurityKeyService(ks, sksOpts...)
	require.NoError(t, err)
	rings := &pubsubsec.KeyRings{}
	require.NoError(t, srv.EnableSecurityKeyPush(rings, pushOpts...))
	require.NoError(t, srv.Start(context.Background()))
	cleanup.Register(t, func() { _ = srv.Close() })
	return &sksServer{srv: srv, url: fmt.Sprintf("opc.tcp://localhost:%d", srv.Port()), sks: h, rings: rings}
}

// connect opens a session with the given policy, mode and user ("" for
// anonymous).
func connect(t *testing.T, url, policy string, mode ua.MessageSecurityMode, user string) *opcua.Client {
	t.Helper()
	p, err := testpki.Get()
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	eps, err := opcua.GetEndpoints(ctx, url)
	require.NoError(t, err)
	var ep *ua.EndpointDescription
	for _, e := range eps {
		if e.SecurityPolicyURI == policy && e.SecurityMode == mode {
			ep = e
		}
	}
	require.NotNil(t, ep, "no endpoint %s %s", policy, mode)
	auth := ua.UserTokenTypeAnonymous
	opts := []opcua.Option{opcua.AutoReconnect(false)}
	if user != "" {
		auth = ua.UserTokenTypeUserName
		opts = append(opts, opcua.AuthUsername(user, testUsers[user]))
	} else {
		opts = append(opts, opcua.AuthAnonymous())
	}
	opts = append(opts, opcua.SecurityFromEndpoint(ep, auth))
	if policy != ua.SecurityPolicyURINone {
		opts = append(opts, opcua.Certificate(p.ClientCert), opcua.PrivateKey(p.ClientKey), opcua.TrustedCertificates(p.ServerCertX509))
	}
	c, err := opcua.NewClient(url, append([]opcua.Option{opcua.InsecureNoSecurity()}, opts...)...)
	require.NoError(t, err)
	require.NoError(t, c.Connect(ctx))
	cleanup.Register(t, func() { _ = c.Close(context.Background()) })
	return c
}

func call(t *testing.T, c *opcua.Client, obj, method *ua.NodeID, args ...any) *ua.CallMethodResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	res, err := c.CallMethod(ctx, obj, method, args...)
	require.NoError(t, err)
	return res
}

func newKeyService(t *testing.T, opts ...pubsubsec.Option) *pubsubsec.KeyService {
	t.Helper()
	ks := pubsubsec.NewKeyService(opts...)
	require.NoError(t, ks.AddSecurityGroup(pubsubsec.SecurityGroupConfig{
		SecurityGroupID:   "sg1",
		SecurityPolicyURI: pubsubsec.PolicyURIAes256CTR,
		KeyLifetime:       time.Hour,
		MaxFutureKeyCount: 2,
		MaxPastKeyCount:   1,
	}))
	return ks
}

func TestSKS_GetSecurityKeys(t *testing.T) {
	ks := newKeyService(t)
	s := startSKS(t, ks)
	alice := connect(t, s.url, basic256Sha256, signAndEncrypt, "alice")

	res := call(t, alice, pubSubID, getKeysID, "sg1", uint32(0), uint32(5))
	require.Equal(t, ua.StatusOK, res.StatusCode)
	require.Len(t, res.OutputArguments, 5)
	require.Equal(t, pubsubsec.PolicyURIAes256CTR, res.OutputArguments[0].Value())
	require.Equal(t, uint32(1), res.OutputArguments[1].Value())
	keys, ok := res.OutputArguments[2].Value().([][]byte)
	require.True(t, ok, "%T", res.OutputArguments[2].Value())
	require.Len(t, keys, 3)
	for _, k := range keys {
		require.Len(t, k, 68)
	}
	ttnk, ok := res.OutputArguments[3].Value().(float64)
	require.True(t, ok)
	require.InDelta(t, float64(time.Hour/time.Millisecond), ttnk, 60_000)
	require.Equal(t, float64(time.Hour/time.Millisecond), res.OutputArguments[4].Value())

	want, err := ks.GetSecurityKeys("sg1", 0, 2)
	require.NoError(t, err)
	require.Equal(t, want.Keys, keys)

	res = call(t, alice, pubSubID, getKeysID, "sg1", uint32(2), uint32(0))
	require.Equal(t, ua.StatusOK, res.StatusCode)
	require.Equal(t, uint32(2), res.OutputArguments[1].Value())

	res = call(t, alice, pubSubID, getKeysID, "nope", uint32(0), uint32(0))
	require.Equal(t, ua.StatusBadNotFound, res.StatusCode)
	res = call(t, alice, pubSubID, getKeysID, "sg1", "x", uint32(0))
	require.Equal(t, ua.StatusBadInvalidArgument, res.StatusCode)
	res = call(t, alice, pubSubID, getKeysID, "sg1")
	require.Equal(t, ua.StatusBadArgumentsMissing, res.StatusCode)

	t.Run("rejected without encryption", func(t *testing.T) {
		for _, mode := range []ua.MessageSecurityMode{ua.MessageSecurityModeNone, ua.MessageSecurityModeSign} {
			policy := basic256Sha256
			if mode == ua.MessageSecurityModeNone {
				policy = ua.SecurityPolicyURINone
			}
			c := connect(t, s.url, policy, mode, "alice")
			res := call(t, c, pubSubID, getKeysID, "sg1", uint32(0), uint32(0))
			require.Equal(t, ua.StatusBadSecurityModeInsufficient, res.StatusCode, mode.String())
			require.Empty(t, res.OutputArguments)
		}
	})
	t.Run("rejected for anonymous", func(t *testing.T) {
		c := connect(t, s.url, basic256Sha256, signAndEncrypt, "")
		res := call(t, c, pubSubID, getKeysID, "sg1", uint32(0), uint32(0))
		require.Equal(t, ua.StatusBadUserAccessDenied, res.StatusCode)
	})
}

func TestSKS_Authorizer(t *testing.T) {
	ks := newKeyService(t, pubsubsec.WithAuthorizer(func(_ context.Context, c *pubsubsec.Caller, op pubsubsec.Operation, gid string) error {
		if op == pubsubsec.OpGetSecurityKeys && c.UserName() == "bob" && gid == "sg1" {
			return nil
		}
		return pubsubsec.RequireRoles(ua.RoleSecurityAdmin.NodeID())(context.Background(), c, op, gid)
	}))
	s := startSKS(t, ks)
	bob := connect(t, s.url, basic256Sha256, signAndEncrypt, "bob")
	require.Equal(t, ua.StatusOK, call(t, bob, pubSubID, getKeysID, "sg1", uint32(0), uint32(0)).StatusCode)
	res := call(t, bob, groupsID, addGroupID, "sg2", 1000.0, pubsubsec.PolicyURIAes128CTR, uint32(1), uint32(1))
	require.Equal(t, ua.StatusBadUserAccessDenied, res.StatusCode)
	res = call(t, bob, pubSubID, getGroupID, "sg1")
	require.Equal(t, ua.StatusBadUserAccessDenied, res.StatusCode)

	alice := connect(t, s.url, basic256Sha256, signAndEncrypt, "alice")
	res = call(t, alice, groupsID, addGroupID, "sg2", 1000.0, pubsubsec.PolicyURIAes128CTR, uint32(1), uint32(1))
	require.Equal(t, ua.StatusOK, res.StatusCode)
	res = call(t, bob, pubSubID, getKeysID, "sg2", uint32(0), uint32(0))
	require.Equal(t, ua.StatusBadUserAccessDenied, res.StatusCode)
	nid, _ := s.sks.SecurityGroupNodeID("sg2")
	res = call(t, bob, groupsID, removeGroupID, nid)
	require.Equal(t, ua.StatusBadUserAccessDenied, res.StatusCode)
}

func TestSKS_AddRemoveSecurityGroup(t *testing.T) {
	t.Parallel()
	ks := newKeyService(t)
	require.NoError(t, ks.AddSecurityGroup(pubsubsec.SecurityGroupConfig{
		SecurityGroupID:     "nested",
		SecurityPolicyURI:   pubsubsec.PolicyURIAes128CTR,
		KeyLifetime:         time.Minute,
		SecurityGroupFolder: []string{"plant", "line 1"},
	}))
	s := startSKS(t, ks)
	alice := connect(t, s.url, basic256Sha256, signAndEncrypt, "alice")
	ctx := context.Background()

	res := call(t, alice, groupsID, addGroupID, "sg2", 1500.0, pubsubsec.PolicyURIAes128CTR, uint32(3), uint32(2))
	require.Equal(t, ua.StatusOK, res.StatusCode)
	require.Equal(t, "sg2", res.OutputArguments[0].Value())
	nid, ok := res.OutputArguments[1].Value().(*ua.NodeID)
	require.True(t, ok)
	cfg, ok := ks.SecurityGroup("sg2")
	require.True(t, ok)
	require.Equal(t, 1500*time.Millisecond, cfg.KeyLifetime)
	require.Equal(t, uint32(3), cfg.MaxFutureKeyCount)
	require.Equal(t, uint32(2), cfg.MaxPastKeyCount)

	// The node is a SecurityGroupType below SecurityGroups with the
	// properties of the group.
	refs, err := alice.Node(groupsID).ReferencedNodes(ctx, id.HasComponent, ua.BrowseDirectionForward, ua.NodeClassObject, false)
	require.NoError(t, err)
	var found bool
	for _, r := range refs {
		found = found || r.ID.Equal(nid)
	}
	require.True(t, found, "SecurityGroups has the group")
	td, err := alice.Node(nid).ReferencedNodes(ctx, id.HasTypeDefinition, ua.BrowseDirectionForward, ua.NodeClassAll, false)
	require.NoError(t, err)
	require.Len(t, td, 1)
	require.Equal(t, uint32(id.SecurityGroupType), td[0].ID.IntID())
	props := map[string]any{}
	pnodes, err := alice.Node(nid).ReferencedNodes(ctx, id.HasProperty, ua.BrowseDirectionForward, ua.NodeClassVariable, false)
	require.NoError(t, err)
	for _, pn := range pnodes {
		bn, err := pn.BrowseName(ctx)
		require.NoError(t, err)
		v, err := pn.Value(ctx)
		require.NoError(t, err)
		props[bn.Name] = v.Value()
	}
	require.Equal(t, map[string]any{
		"SecurityGroupId":   "sg2",
		"KeyLifetime":       1500.0,
		"SecurityPolicyUri": pubsubsec.PolicyURIAes128CTR,
		"MaxFutureKeyCount": uint32(3),
		"MaxPastKeyCount":   uint32(2),
	}, props)

	res = call(t, alice, pubSubID, getGroupID, "sg2")
	require.Equal(t, ua.StatusOK, res.StatusCode)
	require.Equal(t, nid, res.OutputArguments[0].Value())
	require.Equal(t, ua.StatusBadNoMatch, call(t, alice, pubSubID, getGroupID, "nope").StatusCode, "§8.3.3")
	// The arguments of GetSecurityGroup (Part 14 §8.3.3).
	require.Equal(t, ua.StatusBadInvalidArgument, call(t, alice, pubSubID, getGroupID, uint32(2)).StatusCode)
	require.Equal(t, ua.StatusBadArgumentsMissing, call(t, alice, pubSubID, getGroupID).StatusCode)
	require.Equal(t, ua.StatusBadTooManyArguments, call(t, alice, pubSubID, getGroupID, "sg2", "sg3").StatusCode)

	// Part 14 §8.5.2: the same parameters again return the existing group
	// with Good_DataIgnored; different ones are Bad_NodeIdExists (below).
	res = call(t, alice, groupsID, addGroupID, "sg2", 1500.0, pubsubsec.PolicyURIAes128CTR, uint32(3), uint32(2))
	require.Equal(t, ua.StatusGoodDataIgnored, res.StatusCode)
	require.Equal(t, "sg2", res.OutputArguments[0].Value())
	require.Equal(t, nid, res.OutputArguments[1].Value())

	cases := []struct {
		name string
		args []any
		want ua.StatusCode
		// bad are the arguments that are Bad_OutOfRange in the
		// inputArgumentResults.
		bad []int
	}{
		{"exists", []any{"sg2", 1000.0, pubsubsec.PolicyURIAes128CTR, uint32(0), uint32(0)}, ua.StatusBadNodeIDExists, nil},
		{"policy", []any{"sg3", 1000.0, "urn:none", uint32(0), uint32(0)}, ua.StatusBadInvalidArgument, []int{2}},
		{"lifetime", []any{"sg3", math.NaN(), pubsubsec.PolicyURIAes128CTR, uint32(0), uint32(0)}, ua.StatusBadInvalidArgument, []int{1}},
		{"name", []any{"", 1000.0, pubsubsec.PolicyURIAes128CTR, uint32(0), uint32(0)}, ua.StatusBadInvalidArgument, []int{0}},
		{"long name, lifetime and policy", []any{strings.Repeat("n", pubsubsec.MaxSecurityGroupIDLength+1), math.NaN(), "urn:none", uint32(0), uint32(0)}, ua.StatusBadInvalidArgument, []int{0, 1, 2}},
		// A wrong type is refused by the Call service (Part 4 §5.12.2.2).
		{"types", []any{"sg3", "1000", pubsubsec.PolicyURIAes128CTR, uint32(0), uint32(0)}, ua.StatusBadInvalidArgument, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res := call(t, alice, groupsID, addGroupID, c.args...)
			require.Equal(t, c.want, res.StatusCode)
			if c.bad == nil {
				return
			}
			want := make([]ua.StatusCode, 5)
			for _, i := range c.bad {
				want[i] = ua.StatusBadOutOfRange
			}
			require.Equal(t, want, res.InputArgumentResults)
		})
	}
	_, ok = ks.SecurityGroup("sg3")
	require.False(t, ok, "no group was added")
	// MaxPastKeyCount + MaxFutureKeyCount is at most 65534: "If the requested
	// value exceeds the limits defined by the SKS, the value is adjusted".
	for i, c := range []struct{ future, past, wantFuture, wantPast uint32 }{
		{32767, 32767, 32767, 32767},
		{65535, 0, 65534, 0},
		{0, 65535, 2, 65532}, // the default MaxFutureKeyCount
		{0, 0, 2, 0},
		{32767, 32768, 32767, 32767},
		{0xffffffff, 0xffffffff, 65534, 0},
	} {
		name := fmt.Sprintf("counts %d", i)
		require.Equal(t, ua.StatusOK, call(t, alice, groupsID, addGroupID, name, 1000.0, pubsubsec.PolicyURIAes128CTR, c.future, c.past).StatusCode)
		cfg, ok = ks.SecurityGroup(name)
		require.True(t, ok)
		require.Equal(t, c.wantFuture, cfg.MaxFutureKeyCount)
		require.Equal(t, c.wantPast, cfg.MaxPastKeyCount)
	}
	// A KeyLifetime that "exceeds the limits defined by the SKS" is adjusted.
	for i, c := range []struct {
		ms   float64
		want time.Duration
	}{
		{1e-7, 100 * time.Millisecond},
		{99.9, 100 * time.Millisecond},
		{100, 100 * time.Millisecond},
		{-1, 100 * time.Millisecond},
		{math.Inf(-1), 100 * time.Millisecond},
		{100.5, 100500 * time.Microsecond},
		{1e13, math.MaxInt64 / time.Millisecond * time.Millisecond},
		{math.Inf(1), math.MaxInt64 / time.Millisecond * time.Millisecond},
	} {
		name := fmt.Sprintf("lifetime %d", i)
		require.Equal(t, ua.StatusOK, call(t, alice, groupsID, addGroupID, name, c.ms, pubsubsec.PolicyURIAes128CTR, uint32(1), uint32(0)).StatusCode)
		cfg, ok = ks.SecurityGroup(name)
		require.True(t, ok)
		require.Equal(t, c.want, cfg.KeyLifetime, "%v", c.ms)
		// The same request again finds the group with the revised values.
		require.Equal(t, ua.StatusGoodDataIgnored, call(t, alice, groupsID, addGroupID, name, c.ms, pubsubsec.PolicyURIAes128CTR, uint32(1), uint32(0)).StatusCode)
	}
	// SupportedSecurityPolicyUris of the root folder: "The default
	// SecurityPolicyUri is the first array element" (§8.5.1).
	policies := ua.NewNumericNodeID(0, id.PublishSubscribeSecurityGroupsSupportedSecurityPolicyURIs)
	pv, err := alice.Node(policies).Value(ctx)
	require.NoError(t, err)
	require.Equal(t, []string{pubsubsec.PolicyURIAes256CTR, pubsubsec.PolicyURIAes128CTR}, pv.Value())
	ps, err := alice.Node(groupsID).ReferencedNodes(ctx, id.HasProperty, ua.BrowseDirectionForward, ua.NodeClassVariable, false)
	require.NoError(t, err)
	require.Len(t, ps, 1)
	require.Equal(t, policies, ps[0].ID)
	// "If 0 is passed in, the SKS sets the default KeyLifetime", and for a null
	// or empty String the default SecurityPolicyUri.
	for name, uri := range map[string]any{"default empty": "", "default null": nil} {
		require.Equal(t, ua.StatusOK, call(t, alice, groupsID, addGroupID, name, 0.0, uri, uint32(0), uint32(0)).StatusCode, name)
		cfg, ok = ks.SecurityGroup(name)
		require.True(t, ok)
		require.Equal(t, time.Hour, cfg.KeyLifetime)
		require.Equal(t, pubsubsec.PolicyURIAes256CTR, cfg.SecurityPolicyURI)
	}

	// A group in a SecurityGroupFolder, added through the folder.
	folder, ok := s.sks.SecurityGroupFolderNodeID("plant", "line 1")
	require.True(t, ok)
	nestedID, ok := s.sks.SecurityGroupNodeID("nested")
	require.True(t, ok)
	fr, err := alice.Node(folder).ReferencedNodes(ctx, id.HasComponent, ua.BrowseDirectionForward, ua.NodeClassAll, false)
	require.NoError(t, err)
	var hasNested, hasAdd bool
	for _, r := range fr {
		hasNested = hasNested || r.ID.Equal(nestedID)
		hasAdd = hasAdd || r.ID.Equal(folderAddID)
	}
	require.True(t, hasNested)
	require.True(t, hasAdd)
	res = call(t, alice, folder, folderAddID, "in-folder", 1000.0, pubsubsec.PolicyURIAes128CTR, uint32(0), uint32(0))
	require.Equal(t, ua.StatusOK, res.StatusCode)
	cfg, _ = ks.SecurityGroup("in-folder")
	require.Equal(t, []string{"plant", "line 1"}, cfg.SecurityGroupFolder)
	require.Equal(t, ua.StatusOK, call(t, alice, folder, folderRemoveID, res.OutputArguments[1].Value()).StatusCode)
	_, ok = ks.SecurityGroup("in-folder")
	require.False(t, ok)
	plant, ok := s.sks.SecurityGroupFolderNodeID("plant")
	require.True(t, ok)
	require.Equal(t, ua.StatusOK, call(t, alice, plant, folderAddID, "in-plant", 1000.0, pubsubsec.PolicyURIAes128CTR, uint32(0), uint32(0)).StatusCode)
	cfg, _ = ks.SecurityGroup("in-plant")
	require.Equal(t, []string{"plant"}, cfg.SecurityGroupFolder)

	// Remove the group: the node goes away.
	require.Equal(t, ua.StatusOK, call(t, alice, groupsID, removeGroupID, nid).StatusCode)
	_, ok = ks.SecurityGroup("sg2")
	require.False(t, ok)
	_, ok = s.sks.SecurityGroupNodeID("sg2")
	require.False(t, ok)
	require.Nil(t, s.srv.Node(nid))
	refs, err = alice.Node(groupsID).ReferencedNodes(ctx, id.HasComponent, ua.BrowseDirectionForward, ua.NodeClassObject, false)
	require.NoError(t, err)
	for _, r := range refs {
		require.False(t, r.ID.Equal(nid))
	}
	require.Equal(t, ua.StatusBadNodeIDUnknown, call(t, alice, groupsID, removeGroupID, nid).StatusCode)
	// Part 14 §8.5.3: Bad_NodeIdInvalid for a node of another type.
	for _, n := range []*ua.NodeID{ua.NewNumericNodeID(0, 1), groupsID, folder} {
		require.Equal(t, ua.StatusBadNodeIDInvalid, call(t, alice, groupsID, removeGroupID, n).StatusCode)
	}
	// SecurityGroupNodeId is a NodeId (OPC 10000-14 §8.5.3); a String broke
	// a constraint (OPC 10000-4 §5.12.2.2).
	require.Equal(t, ua.StatusBadInvalidArgument, call(t, alice, groupsID, removeGroupID, "sg2").StatusCode)

	// Groups added through the Go API get nodes too; Close detaches.
	require.NoError(t, ks.AddSecurityGroup(pubsubsec.SecurityGroupConfig{SecurityGroupID: "api", SecurityPolicyURI: pubsubsec.PolicyURIAes128CTR, KeyLifetime: time.Second}))
	_, ok = s.sks.SecurityGroupNodeID("api")
	require.True(t, ok)
	require.Same(t, ks, s.sks.KeyService())
	s.sks.Close()
	require.NoError(t, ks.AddSecurityGroup(pubsubsec.SecurityGroupConfig{SecurityGroupID: "late", SecurityPolicyURI: pubsubsec.PolicyURIAes128CTR, KeyLifetime: time.Second}))
	_, ok = s.sks.SecurityGroupNodeID("late")
	require.False(t, ok)
	res = call(t, alice, groupsID, addGroupID, "late2", 1000.0, pubsubsec.PolicyURIAes128CTR, uint32(0), uint32(0))
	require.Equal(t, ua.StatusBadNotSupported, res.StatusCode)
	_, ok = s.sks.SecurityGroupFolderNodeID("nope")
	require.False(t, ok)

	t.Run("rejected without encryption", func(t *testing.T) {
		c := connect(t, s.url, basic256Sha256, ua.MessageSecurityModeSign, "alice")
		require.Equal(t, ua.StatusBadSecurityModeInsufficient, call(t, c, pubSubID, getGroupID, "nested").StatusCode)
	})
	// AddSecurityGroup and RemoveSecurityGroup need a signed channel (§8.5.2,
	// §8.5.3).
	t.Run("rejected without signing", func(t *testing.T) {
		c := connect(t, s.url, ua.SecurityPolicyURINone, ua.MessageSecurityModeNone, "alice")
		require.Equal(t, ua.StatusBadSecurityModeInsufficient, call(t, c, groupsID, addGroupID, "x", 1000.0, pubsubsec.PolicyURIAes128CTR, uint32(0), uint32(0)).StatusCode)
		require.Equal(t, ua.StatusBadSecurityModeInsufficient, call(t, c, groupsID, removeGroupID, nestedID).StatusCode)
		require.Equal(t, ua.StatusBadSecurityModeInsufficient, call(t, c, plant, folderRemoveID, nestedID).StatusCode)
	})
}

func TestSKS_SetSecurityKeys(t *testing.T) {
	ks := newKeyService(t)
	s := startSKS(t, ks)
	p := pubsubsec.Aes128CTR()
	ring := pubsubsec.NewKeyRing("pushed", p)
	s.rings.Add(ring)
	alice := connect(t, s.url, basic256Sha256, signAndEncrypt, "alice")

	key := func(b byte) []byte {
		k := make([]byte, p.KeyLength())
		k[0] = b
		return k
	}
	res := call(t, alice, pubSubID, setKeysID, "pushed", p.URI(), uint32(7), key(7), [][]byte{key(8), key(9)}, 60_000.0, 120_000.0)
	require.Equal(t, ua.StatusOK, res.StatusCode)
	require.Equal(t, []uint32{7, 8, 9}, ring.TokenIDs())
	require.Equal(t, 2*time.Minute, ring.KeyLifetime())
	k, err := ring.CurrentKeys()
	require.NoError(t, err)
	require.Equal(t, byte(7), k.SigningKey[0])

	// No future keys: an empty array.
	res = call(t, alice, pubSubID, setKeysID, "pushed", p.URI(), uint32(8), key(8), [][]byte{}, 0.0, 1000.0)
	require.Equal(t, ua.StatusOK, res.StatusCode, res.StatusCode.Error())
	require.Equal(t, uint32(8), ring.CurrentTokenID())

	cases := []struct {
		name string
		args []any
		want ua.StatusCode
	}{
		{"unknown group", []any{"nope", p.URI(), uint32(1), key(1), [][]byte{}, 0.0, 1000.0}, ua.StatusBadNotFound},
		{"policy", []any{"pushed", pubsubsec.PolicyURIAes256CTR, uint32(1), key(1), [][]byte{}, 0.0, 1000.0}, ua.StatusBadSecurityPolicyRejected},
		{"key length", []any{"pushed", p.URI(), uint32(1), []byte{1, 2}, [][]byte{}, 0.0, 1000.0}, ua.StatusBadSecurityChecksFailed},
		{"token 0", []any{"pushed", p.URI(), uint32(0), key(1), [][]byte{}, 0.0, 1000.0}, ua.StatusBadInvalidArgument},
		{"lifetime", []any{"pushed", p.URI(), uint32(1), key(1), [][]byte{}, 0.0, -5.0}, ua.StatusBadInvalidArgument},
		{"scalar future keys", []any{"pushed", p.URI(), uint32(1), key(1), key(2), 0.0, 1000.0}, ua.StatusBadInvalidArgument},
		// FutureKeys is ValueRank 1, "an array with one dimension" (OPC
		// 10000-3 §5.6.2): a matrix of keys broke a constraint (OPC
		// 10000-4 §5.12.2.2).
		{"matrix of future keys", []any{"pushed", p.URI(), uint32(1), key(1), ua.MustVariant([][][]byte{{key(2)}, {key(3)}}), 0.0, 1000.0}, ua.StatusBadInvalidArgument},
		{"missing", []any{"pushed", p.URI()}, ua.StatusBadArgumentsMissing},
	}
	// The inputArgumentResults (OPC 10000-4 §5.12.2.4, Table 61).
	res = call(t, alice, pubSubID, setKeysID, "pushed", p.URI(), uint32(0), key(1), [][]byte{}, -1.0, -5.0)
	require.Equal(t, ua.StatusBadInvalidArgument, res.StatusCode)
	bad := ua.StatusBadOutOfRange
	require.Equal(t, []ua.StatusCode{0, 0, bad, 0, 0, bad, bad}, res.InputArgumentResults)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			require.Equal(t, c.want, call(t, alice, pubSubID, setKeysID, c.args...).StatusCode)
		})
	}

	anon := connect(t, s.url, basic256Sha256, signAndEncrypt, "")
	require.Equal(t, ua.StatusBadUserAccessDenied, call(t, anon, pubSubID, setKeysID, "pushed", p.URI(), uint32(1), key(1), [][]byte{}, 0.0, 1000.0).StatusCode)
	sign := connect(t, s.url, basic256Sha256, ua.MessageSecurityModeSign, "alice")
	require.Equal(t, ua.StatusBadSecurityModeInsufficient, call(t, sign, pubSubID, setKeysID, "pushed", p.URI(), uint32(1), key(1), [][]byte{}, 0.0, 1000.0).StatusCode)
	require.Equal(t, uint32(8), ring.CurrentTokenID())
}

func TestSKS_EnableErrors(t *testing.T) {
	srv, err := server.New(server.InsecureNoSecurity(), server.EndPoint("localhost", 0))
	require.NoError(t, err)
	_, err = srv.EnableSecurityKeyService(nil)
	require.Error(t, err)
	require.Error(t, srv.EnableSecurityKeyPush(nil))

	// A namespace of the caller's choice, and the default one is reused.
	ns := server.NewNodeNameSpace(srv, "urn:test:sks")
	ks := newKeyService(t)
	h, err := srv.EnableSecurityKeyService(ks, server.SKSNamespace(ns), nil)
	require.NoError(t, err)
	nid, ok := h.SecurityGroupNodeID("sg1")
	require.True(t, ok)
	require.Equal(t, ns.ID(), nid.Namespace())
	require.NoError(t, srv.EnableSecurityKeyPush(&pubsubsec.KeyRings{}, server.SKSAuthorizer(pubsubsec.AllowAll)))
	require.NoError(t, srv.EnableSecurityKeyPush(&pubsubsec.KeyRings{}))
	n := len(srv.Namespaces())
	require.NoError(t, srv.EnableSecurityKeyPush(&pubsubsec.KeyRings{}))
	require.Len(t, srv.Namespaces(), n)

	// The method nodes have the AccessRestrictions of the NodeSet, and the
	// Methods of the types those of their instances.
	for m, want := range map[*ua.NodeID]ua.AccessRestrictionType{
		getKeysID:      ua.AccessRestrictionTypeSigningRequired | ua.AccessRestrictionTypeEncryptionRequired,
		getGroupID:     ua.AccessRestrictionTypeSigningRequired | ua.AccessRestrictionTypeEncryptionRequired,
		setKeysID:      ua.AccessRestrictionTypeSigningRequired | ua.AccessRestrictionTypeEncryptionRequired,
		addGroupID:     ua.AccessRestrictionTypeSigningRequired,
		removeGroupID:  ua.AccessRestrictionTypeSigningRequired,
		folderAddID:    ua.AccessRestrictionTypeSigningRequired,
		folderRemoveID: ua.AccessRestrictionTypeSigningRequired,
		addFolderID:    ua.AccessRestrictionTypeSigningRequired,
		removeFolderID: ua.AccessRestrictionTypeSigningRequired,
		invalidateID:   ua.AccessRestrictionTypeSigningRequired,
		rotateID:       ua.AccessRestrictionTypeSigningRequired,
	} {
		av, err := srv.Node(m).Attribute(ua.AttributeIDAccessRestrictions)
		require.NoError(t, err)
		require.Equal(t, uint16(want), av.Value.Value.Value(), m.String())
	}
}
