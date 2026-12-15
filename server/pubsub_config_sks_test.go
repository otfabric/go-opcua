// SPDX-License-Identifier: MIT

package server_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/pubsub/remote"
	pubsubsec "github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/server/pubsubstore"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx/fxstore"
	"github.com/otfabric/go-opcua/uafx/fxstore/storetest"
)

const (
	refSG     = ua.PubSubConfigurationRefMaskReferenceSecurityGroup
	refTarget = ua.PubSubConfigurationRefMaskReferencePushTarget
)

// cfgSKS is a server with PubSub, the SecurityGroup sg1 and a KeyPusher,
// whose pushes are in pushed.
type cfgSKS struct {
	*pushSKS
	pushed chan string
	fn     atomic.Pointer[func(ctx context.Context) ua.StatusCode]
}

func startCfgSKS(t *testing.T, ks *pubsubsec.KeyService, pusher pubsubsec.KeyPusherConfig, opts ...server.Option) *cfgSKS {
	t.Helper()
	s := &cfgSKS{pushed: make(chan string, 64)}
	pusher.Dial = func(_ context.Context, tg pubsubsec.PushTarget) (pubsubsec.PushSession, error) {
		return recSession{uri: tg.ApplicationURI, pushed: s.pushed}, nil
	}
	p, err := pubsubsec.NewKeyPusher(ks, pusher)
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = p.Close() })
	all := append([]server.Option{server.WithPubSub(nil)}, opts...)
	s.pushSKS = &pushSKS{sksServer: startSKSServer(t, ks, all, []server.SKSOption{server.SKSKeyPusher(p)}), ks: ks, p: p}
	s.srv.RegisterMethod(nid(id.Server), psStoreBridge, func(ctx context.Context, _, _ *ua.NodeID, _ []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		return nil, (*s.fn.Load())(ctx)
	})
	return s
}

// recSession sends the target, SecurityGroupId and token of a push.
type recSession struct {
	uri    string
	pushed chan<- string
}

func (r recSession) SetSecurityKeys(_ context.Context, g string, k *pubsubsec.SecurityKeys) error {
	select {
	case r.pushed <- fmt.Sprintf("%s/%s/%d", r.uri, g, k.FirstTokenID):
	default:
	}
	return nil
}
func (recSession) Close(context.Context) error { return nil }

// await waits for every push of want, in any order.
func (s *cfgSKS) await(t *testing.T, want ...string) {
	t.Helper()
	timeout := time.After(20 * time.Second)
	for len(want) > 0 {
		select {
		case p := <-s.pushed:
			want = slices.DeleteFunc(want, func(w string) bool { return w == p })
		case <-timeout:
			t.Fatalf("no push of %v", want)
		}
	}
}

func (s *cfgSKS) remote(t *testing.T, mode ua.MessageSecurityMode, user string) *remote.Client {
	t.Helper()
	policy := basic256Sha256
	if mode == ua.MessageSecurityModeNone {
		policy = ua.SecurityPolicyURINone
	}
	return remote.New(connect(t, s.url, policy, mode, user))
}

// bridge runs fn in a Method call of alice.
func (s *cfgSKS) bridge(t *testing.T, fn func(ctx context.Context) ua.StatusCode) ua.StatusCode {
	t.Helper()
	return s.bridgeAs(t, signAndEncrypt, "alice", fn)
}

// bridgeAs runs fn in a Method call of user over a channel of mode.
func (s *cfgSKS) bridgeAs(t *testing.T, mode ua.MessageSecurityMode, user string, fn func(ctx context.Context) ua.StatusCode) ua.StatusCode {
	t.Helper()
	s.fn.Store(&fn)
	policy := basic256Sha256
	if mode == ua.MessageSecurityModeNone {
		policy = ua.SecurityPolicyURINone
	}
	return psCall(t, connect(t, s.url, policy, mode, user), nid(id.Server), psStoreBridge).StatusCode
}

func fileGroup(name string) *ua.SecurityGroupDataType {
	return &ua.SecurityGroupDataType{Name: name, KeyLifetime: 60_000, SecurityPolicyURI: pubsubsec.PolicyURIAes128CTR, MaxFutureKeyCount: 2, MaxPastKeyCount: 1}
}

func fileTarget(uri string, groups ...string) *ua.PubSubKeyPushTargetDataType {
	return &ua.PubSubKeyPushTargetDataType{
		ApplicationURI: uri, EndpointURL: "opc.tcp://host:4840", SecurityPolicyURI: basic256Sha256,
		UserTokenType: &ua.UserTokenPolicy{PolicyID: "anon"}, RequestedKeyCount: 3, RetryInterval: 60_000, SecurityGroups: groups,
	}
}

func sgFile(groups ...*ua.SecurityGroupDataType) *ua.PubSubConfiguration2DataType {
	return &ua.PubSubConfiguration2DataType{SecurityGroups: groups}
}

// TestPubSubConfigurationSKS: CloseAndUpdate adds, modifies and removes
// SecurityGroups and PubSubKeyPushTargets (OPC 10000-14 §6.2.12.2, §6.2.12.3,
// §9.1.3.7.2, §9.1.3.7.6), with the Objects of the SKS.
func TestPubSubConfigurationSKS(t *testing.T) {
	ks := newKeyService(t)
	s := startCfgSKS(t, ks, pubsubsec.KeyPusherConfig{})
	alice := connect(t, s.url, basic256Sha256, signAndEncrypt, "alice")
	r := remote.New(alice)
	ctx := context.Background()
	// The file has the configuration of the SKS.
	cfg, err := r.ReadConfiguration(ctx)
	require.NoError(t, err)
	require.Len(t, cfg.SecurityGroups, 1)
	require.Equal(t, &ua.SecurityGroupDataType{Name: "sg1", KeyLifetime: 3_600_000, SecurityPolicyURI: pubsubsec.PolicyURIAes256CTR,
		MaxFutureKeyCount: 2, MaxPastKeyCount: 1, SecurityGroupID: "sg1"}, withoutEmpty(cfg.SecurityGroups[0]))
	require.Empty(t, cfg.PubSubKeyPushTargets)

	named, byID := fileGroup("named"), fileGroup("")
	named.SecurityGroupFolder = []string{"plant", "line"}
	byID.SecurityGroupID = "by-id"
	byID.KeyLifetime, byID.SecurityPolicyURI, byID.MaxFutureKeyCount, byID.MaxPastKeyCount = 0, "", 0, math.MaxUint32
	t1 := fileTarget("urn:t1", "named", "by-id", "named")
	t1.PushTargetFolder = []string{"west"}
	t2 := fileTarget("urn:t2")
	t2.UserTokenType = nil
	res := updateResult(t, r, &ua.PubSubConfiguration2DataType{
		SecurityGroups:       []*ua.SecurityGroupDataType{named, byID, fileGroup("")},
		PubSubKeyPushTargets: []*ua.PubSubKeyPushTargetDataType{t1, t2},
	}, true,
		// The SecurityGroups come first whatever the order.
		remote.Ref(refAdd, refTarget, 0, 0, 0), remote.Ref(refAdd, refSG, 0, 0, 0), remote.Ref(refAdd, refSG, 0, 0, 1),
		remote.Ref(refAdd, refSG, 0, 0, 2), remote.Ref(refAdd, refTarget, 0, 0, 1))
	require.True(t, res.ChangesApplied)
	require.Equal(t, make([]ua.StatusCode, 5), res.Results)
	names := map[string]bool{}
	for _, v := range res.Values {
		names[v.Name] = true
		require.Nil(t, v.Identifier.Value(), v.Name)
	}
	require.Equal(t, map[string]bool{"urn:t1": true, "named": true, "by-id": true, "SecurityGroup1": true, "urn:t2": true}, names)
	s.await(t, "urn:t1/named/1", "urn:t1/by-id/1")
	require.Equal(t, res.Objects[1], mustGroupNode(t, s, "named"))
	require.Equal(t, res.Objects[3], mustGroupNode(t, s, "SecurityGroup1"))
	require.Equal(t, "urn:t1", prop(t, alice, res.Objects[0], "ApplicationUri"))
	require.ElementsMatch(t, []string{res.Objects[1].String(), res.Objects[2].String()},
		refs(t, alice, res.Objects[0], id.HasPushedSecurityGroup, ua.BrowseDirectionForward))
	line, ok := s.sks.SecurityGroupFolderNodeID("plant", "line")
	require.True(t, ok)
	require.Contains(t, refs(t, alice, line, id.HasComponent, ua.BrowseDirectionForward), res.Objects[1].String())
	// The defaults and limits of AddSecurityGroup (§8.5.2).
	got, ok := ks.SecurityGroup("by-id")
	require.True(t, ok)
	require.Equal(t, pubsubsec.SecurityGroupConfig{SecurityGroupID: "by-id", SecurityPolicyURI: pubsubsec.PolicyURIAes256CTR,
		KeyLifetime: time.Hour, MaxFutureKeyCount: 2, MaxPastKeyCount: 0xfffc}, got)
	cfg, err = r.ReadConfiguration(ctx)
	require.NoError(t, err)
	require.Len(t, cfg.SecurityGroups, 4)
	require.Len(t, cfg.PubSubKeyPushTargets, 2)
	require.Equal(t, []string{"by-id", "named"}, cfg.PubSubKeyPushTargets[0].SecurityGroups)
	require.Equal(t, []string{"west"}, cfg.PubSubKeyPushTargets[0].PushTargetFolder)
	require.Equal(t, ua.UserTokenTypeAnonymous, cfg.PubSubKeyPushTargets[1].UserTokenType.TokenType)

	// A file that was read and is written back changes no key.
	all := []*ua.PubSubConfigurationRefDataType{}
	for i := range cfg.SecurityGroups {
		all = append(all, remote.Ref(refModify, refSG, 0, 0, uint16(i)))
	}
	res = updateResult(t, r, cfg, true, all...)
	require.True(t, res.ChangesApplied)
	require.Empty(t, res.Values)
	k, err := ks.GetSecurityKeys("named", 0, 0)
	require.NoError(t, err)
	require.Equal(t, uint32(1), k.FirstTokenID)

	// ElementModify: another policy invalidates the keys (§6.2.12.2), which
	// are pushed (§8.4.2), another folder moves the Object, which stays.
	mod := fileGroup("named")
	mod.SecurityPolicyURI, mod.SecurityGroupFolder, mod.MaxFutureKeyCount = pubsubsec.PolicyURIAes256CTR, []string{"plant"}, 3
	mod.SecurityGroupID = "named"
	node := mustGroupNode(t, s, "named")
	res = updateResult(t, r, sgFile(mod), true, remote.Ref(refModify, refSG, 0, 0, 0))
	require.Equal(t, []*ua.NodeID{node}, res.Objects)
	s.await(t, "urn:t1/named/4")
	require.Equal(t, pubsubsec.PolicyURIAes256CTR, prop(t, alice, node, "SecurityPolicyUri"))
	require.Equal(t, uint32(3), prop(t, alice, node, "MaxFutureKeyCount"))
	plant, ok := s.sks.SecurityGroupFolderNodeID("plant")
	require.True(t, ok)
	require.Contains(t, refs(t, alice, plant, id.HasComponent, ua.BrowseDirectionForward), node.String())
	require.NotContains(t, refs(t, alice, line, id.HasComponent, ua.BrowseDirectionForward), node.String())
	require.Equal(t, []string{plant.String()}, refs(t, alice, node, id.HasComponent, ua.BrowseDirectionInverse))

	// A target: other SecurityGroups, then another EndpointUrl, which is a
	// new target (§8.6.1). All its SecurityGroups are pushed.
	change := fileTarget("urn:t1", "named", "SecurityGroup1")
	change.PushTargetFolder = []string{"west"}
	res = updateResult(t, r, &ua.PubSubConfiguration2DataType{PubSubKeyPushTargets: []*ua.PubSubKeyPushTargetDataType{change}}, true, remote.Ref(refModify, refTarget, 0, 0, 0))
	require.Equal(t, []ua.StatusCode{ua.StatusOK}, res.Results)
	s.await(t, "urn:t1/named/4", "urn:t1/SecurityGroup1/1")
	change.EndpointURL = "opc.tcp://other:4840"
	res = updateResult(t, r, &ua.PubSubConfiguration2DataType{PubSubKeyPushTargets: []*ua.PubSubKeyPushTargetDataType{change}}, true, remote.Ref(refModify, refTarget, 0, 0, 0))
	s.await(t, "urn:t1/named/4", "urn:t1/SecurityGroup1/1")
	require.Equal(t, "opc.tcp://other:4840", prop(t, alice, res.Objects[0], "EndpointUrl"))
	require.Len(t, refs(t, alice, res.Objects[0], id.HasPushedSecurityGroup, ua.BrowseDirectionForward), 2)

	// The removals come first: the file may have a name twice (§9.1.3.7.6).
	// The SecurityGroup that replaces one starts after its reservation.
	old, err := s.ks.GetSecurityKeys("named", 0, 100)
	require.NoError(t, err)
	first := old.FirstTokenID + uint32(len(old.Keys)) - 1 + pubsubsec.DefaultReservedTokenIDs + 1
	again := fileTarget("urn:t2", "named")
	res = updateResult(t, r, &ua.PubSubConfiguration2DataType{
		SecurityGroups:       []*ua.SecurityGroupDataType{{Name: "named"}, fileGroup("named"), {Name: "SecurityGroup1"}},
		PubSubKeyPushTargets: []*ua.PubSubKeyPushTargetDataType{{ApplicationURI: "urn:t2"}, again, {ApplicationURI: "urn:t1"}},
	}, true,
		remote.Ref(refAdd, refTarget, 0, 0, 1), remote.Ref(refRemove, refTarget, 0, 0, 0), remote.Ref(refRemove, refTarget, 0, 0, 2),
		remote.Ref(refAdd, refSG, 0, 0, 1), remote.Ref(refRemove, refSG, 0, 0, 0), remote.Ref(refRemove, refSG, 0, 0, 2))
	require.Equal(t, make([]ua.StatusCode, 6), res.Results)
	s.await(t, fmt.Sprintf("urn:t2/named/%d", first))
	null := ua.NewTwoByteNodeID(0)
	require.Equal(t, []*ua.NodeID{null, null, null}, []*ua.NodeID{res.Objects[1], res.Objects[2], res.Objects[4]})
	require.Equal(t, mustGroupNode(t, s, "named"), res.Objects[3])
	require.Equal(t, []string{res.Objects[3].String()}, refs(t, alice, res.Objects[0], id.HasPushedSecurityGroup, ua.BrowseDirectionForward))
	require.Equal(t, 60_000.0, prop(t, alice, res.Objects[3], "KeyLifetime"))
	cfg, err = r.ReadConfiguration(ctx)
	require.NoError(t, err)
	require.Len(t, cfg.SecurityGroups, 3)
	require.Len(t, cfg.PubSubKeyPushTargets, 1)

	// Methods change the file too.
	require.Equal(t, ua.StatusOK, call(t, alice, pushRootID, rootRemove, res.Objects[0]).StatusCode)
	cfg, err = r.ReadConfiguration(ctx)
	require.NoError(t, err)
	require.Empty(t, cfg.PubSubKeyPushTargets)

	// A server that is detached from the SKS does not change it, and the file
	// keeps what it has.
	s.sks.Close()
	res = updateResult(t, r, sgFile(fileGroup("x")), false, remote.Ref(refAdd, refSG, 0, 0, 0))
	require.Equal(t, []ua.StatusCode{ua.StatusBadNotSupported}, res.Results)
	closed, err := r.ReadConfiguration(ctx)
	require.NoError(t, err)
	require.Len(t, closed.SecurityGroups, 3)
	require.Equal(t, cfg, closed)
}

// withoutEmpty has nil for an empty slice.
func withoutEmpty(g *ua.SecurityGroupDataType) *ua.SecurityGroupDataType {
	c := *g
	c.SecurityGroupFolder, c.RolePermissions, c.GroupProperties = nil, nil, nil
	return &c
}

func mustGroupNode(t *testing.T, s *cfgSKS, name string) *ua.NodeID {
	t.Helper()
	n, ok := s.sks.SecurityGroupNodeID(name)
	require.True(t, ok, name)
	return n
}

// TestPubSubConfigurationSKS_Errors: the results of elements that are refused
// (OPC 10000-14 §9.1.3.7.2, §9.1.3.7.6), which change nothing.
func TestPubSubConfigurationSKS_Errors(t *testing.T) {
	t.Parallel()
	ks := newKeyService(t)
	s := startCfgSKS(t, ks, pubsubsec.KeyPusherConfig{})
	r := s.remote(t, signAndEncrypt, "alice")
	require.NoError(t, s.p.AddPushTarget(pubsubsec.PushTarget{ApplicationURI: "urn:have", EndpointURL: "opc.tcp://h:4840",
		SecurityPolicyURI: basic256Sha256, RequestedKeyCount: 3, RetryInterval: time.Minute}))
	groups := func(change func(*ua.SecurityGroupDataType)) *ua.PubSubConfiguration2DataType {
		g := fileGroup("n")
		change(g)
		return sgFile(g)
	}
	targets := func(change func(*ua.PubSubKeyPushTargetDataType)) *ua.PubSubConfiguration2DataType {
		x := fileTarget("urn:n", "sg1")
		change(x)
		return &ua.PubSubConfiguration2DataType{PubSubKeyPushTargets: []*ua.PubSubKeyPushTargetDataType{x}}
	}
	kv := []*ua.KeyValuePair{{Value: ua.MustVariant(int32(1))}} // no key
	deep := slices.Repeat([]string{"f"}, 33)
	for _, tc := range []struct {
		name string
		op   ua.PubSubConfigurationRefMask
		cfg  *ua.PubSubConfiguration2DataType
		want ua.StatusCode
	}{
		{"group index", refAdd | refSG, sgFile(), ua.StatusBadInvalidArgument},
		{"group exists", refAdd | refSG, groups(func(g *ua.SecurityGroupDataType) { g.Name = "sg1" }), ua.StatusBadBrowseNameDuplicated},
		{"match", refMatch | refSG, groups(func(*ua.SecurityGroupDataType) {}), ua.StatusBadInvalidArgument},
		{"add or match", refAdd | refMatch | refSG, groups(func(*ua.SecurityGroupDataType) {}), ua.StatusBadInvalidArgument},
		{"two kinds", refAdd | refSG | refTarget, groups(func(*ua.SecurityGroupDataType) {}), ua.StatusBadInvalidArgument},
		{"modify no group", refModify | refSG, groups(func(*ua.SecurityGroupDataType) {}), ua.StatusBadNoMatch},
		{"remove no group", refRemove | refSG, groups(func(*ua.SecurityGroupDataType) {}), ua.StatusBadNoMatch},
		{"remove no name", refRemove | refSG, groups(func(g *ua.SecurityGroupDataType) { g.Name = "" }), ua.StatusBadNoMatch},
		{"other id", refAdd | refSG, groups(func(g *ua.SecurityGroupDataType) { g.SecurityGroupID = "m" }), ua.StatusBadInvalidArgument},
		{"NaN", refAdd | refSG, groups(func(g *ua.SecurityGroupDataType) { g.KeyLifetime = math.NaN() }), ua.StatusBadInvalidArgument},
		{"policy", refAdd | refSG, groups(func(g *ua.SecurityGroupDataType) { g.SecurityPolicyURI = "nope" }), ua.StatusBadInvalidArgument},
		{"long name", refAdd | refSG, groups(func(g *ua.SecurityGroupDataType) { g.Name = string(bytes.Repeat([]byte("n"), 1000)) }), ua.StatusBadInvalidArgument},
		{"folder", refAdd | refSG, groups(func(g *ua.SecurityGroupDataType) { g.SecurityGroupFolder = []string{"a", ""} }), ua.StatusBadInvalidArgument},
		{"folder utf8", refAdd | refSG, groups(func(g *ua.SecurityGroupDataType) { g.SecurityGroupFolder = []string{"\xff"} }), ua.StatusBadInvalidArgument},
		{"deep folder", refAdd | refSG, groups(func(g *ua.SecurityGroupDataType) { g.SecurityGroupFolder = deep }), ua.StatusBadResourceUnavailable},
		{"permissions", refAdd | refSG, groups(func(g *ua.SecurityGroupDataType) { g.RolePermissions = []*ua.RolePermissionType{{RoleID: nid(0)}} }), ua.StatusBadInvalidArgument},
		{"group properties", refAdd | refSG, groups(func(g *ua.SecurityGroupDataType) { g.GroupProperties = kv }), ua.StatusBadInvalidArgument},
		{"invalid modification", refModify | refSG, groups(func(g *ua.SecurityGroupDataType) { g.Name, g.KeyLifetime = "sg1", math.NaN() }), ua.StatusBadInvalidArgument},
		{"target index", refAdd | refTarget, sgFile(), ua.StatusBadInvalidArgument},
		{"target exists", refAdd | refTarget, targets(func(x *ua.PubSubKeyPushTargetDataType) { x.ApplicationURI = "urn:have" }), ua.StatusBadBrowseNameDuplicated},
		{"target match", refMatch | refTarget, targets(func(*ua.PubSubKeyPushTargetDataType) {}), ua.StatusBadInvalidArgument},
		{"modify no target", refModify | refTarget, targets(func(*ua.PubSubKeyPushTargetDataType) {}), ua.StatusBadNoMatch},
		{"remove no target", refRemove | refTarget, targets(func(*ua.PubSubKeyPushTargetDataType) {}), ua.StatusBadNoMatch},
		{"no ApplicationUri", refAdd | refTarget, targets(func(x *ua.PubSubKeyPushTargetDataType) { x.ApplicationURI = "" }), ua.StatusBadInvalidArgument},
		{"few keys", refAdd | refTarget, targets(func(x *ua.PubSubKeyPushTargetDataType) { x.RequestedKeyCount = 2 }), ua.StatusBadInvalidArgument},
		{"retry", refAdd | refTarget, targets(func(x *ua.PubSubKeyPushTargetDataType) { x.RetryInterval = math.NaN() }), ua.StatusBadInvalidArgument},
		{"user token", refAdd | refTarget, targets(func(x *ua.PubSubKeyPushTargetDataType) {
			x.UserTokenType = &ua.UserTokenPolicy{TokenType: ua.UserTokenTypeCertificate}
		}), ua.StatusBadInvalidArgument},
		{"target properties", refAdd | refTarget, targets(func(x *ua.PubSubKeyPushTargetDataType) { x.PushTargetProperties = kv }), ua.StatusBadInvalidArgument},
		{"target folder", refAdd | refTarget, targets(func(x *ua.PubSubKeyPushTargetDataType) { x.PushTargetFolder = []string{""} }), ua.StatusBadInvalidArgument},
		{"no such group", refAdd | refTarget, targets(func(x *ua.PubSubKeyPushTargetDataType) { x.SecurityGroups = []string{"none"} }), ua.StatusBadConfigurationError},
		{"invalid target", refModify | refTarget, targets(func(x *ua.PubSubKeyPushTargetDataType) { x.ApplicationURI, x.EndpointURL = "urn:have", "x" }), ua.StatusBadInvalidArgument},
		{"subscribed data set", refAdd | ua.PubSubConfigurationRefMaskReferenceSubDataset, sgFile(), ua.StatusBadNotSupported},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := updateResult(t, r, tc.cfg, false, remote.Ref(tc.op, 0, 0, 0, 0))
			require.False(t, res.ChangesApplied)
			require.Equal(t, []ua.StatusCode{tc.want}, res.Results)
			require.Len(t, res.Objects, 1)
			require.Len(t, ks.SecurityGroups(), 1)
			require.Len(t, s.p.PushTargets(), 1)
		})
	}

	// RequireCompleteUpdate: one that is refused makes none (§9.1.3.7.6).
	// Without it the others are made; a target with a removed SecurityGroup
	// is refused.
	cfg := &ua.PubSubConfiguration2DataType{
		SecurityGroups:       []*ua.SecurityGroupDataType{{Name: "sg1"}, fileGroup("n")},
		PubSubKeyPushTargets: []*ua.PubSubKeyPushTargetDataType{fileTarget("urn:n", "sg1")},
		Connections:          []*ua.PubSubConnectionDataType{{Name: "invalid"}},
	}
	ops := []*ua.PubSubConfigurationRefDataType{remote.Ref(refRemove, refSG, 0, 0, 0), remote.Ref(refAdd, refSG, 0, 0, 1),
		remote.Ref(refAdd, refTarget, 0, 0, 0), remote.Ref(refAdd, refConn, 0, 0, 0)}
	want := []ua.StatusCode{ua.StatusOK, ua.StatusOK, ua.StatusBadConfigurationError, ua.StatusBadConfigurationError}
	res := updateResult(t, r, cfg, true, ops...)
	require.False(t, res.ChangesApplied)
	require.Equal(t, want, res.Results)
	require.Len(t, ks.SecurityGroups(), 1)
	require.Equal(t, "sg1", ks.SecurityGroups()[0].SecurityGroupID)
	res = updateResult(t, r, cfg, false, ops...)
	require.True(t, res.ChangesApplied)
	require.Equal(t, want, res.Results)
	require.Len(t, ks.SecurityGroups(), 1)
	require.Equal(t, "n", ks.SecurityGroups()[0].SecurityGroupID)

	// A SecurityGroup the KeyPusher has no part in: a server without one.
	plain := startSKSServer(t, newKeyService(t), []server.Option{server.WithPubSub(nil)}, nil)
	rp := remote.New(connect(t, plain.url, basic256Sha256, signAndEncrypt, "alice"))
	res = updateResult(t, rp, &ua.PubSubConfiguration2DataType{
		SecurityGroups:       []*ua.SecurityGroupDataType{fileGroup("n")},
		PubSubKeyPushTargets: []*ua.PubSubKeyPushTargetDataType{fileTarget("urn:n")},
	}, false, remote.Ref(refAdd, refSG, 0, 0, 0), remote.Ref(refAdd, refTarget, 0, 0, 0))
	require.Equal(t, []ua.StatusCode{ua.StatusOK, ua.StatusBadNotSupported}, res.Results)
	got, err := rp.ReadConfiguration(context.Background())
	require.NoError(t, err)
	require.Len(t, got.SecurityGroups, 2)
	require.Empty(t, got.PubSubKeyPushTargets)
}

// denyCalls is an AccessController that refuses calls of some Methods of
// namespace 0.
type denyCalls struct {
	server.DefaultAccessController
	deny atomic.Uint32
}

func (d *denyCalls) CheckCall(_ context.Context, _ *server.Session, m *ua.NodeID) ua.StatusCode {
	if n := d.deny.Load(); n != 0 && m.Equal(nid(n)) {
		return ua.StatusBadUserAccessDenied
	}
	return ua.StatusOK
}

// TestPubSubConfigurationSKS_Authorization: every element needs what the
// Methods that make the change need ("may require different user
// credentials", OPC 10000-14 §9.1.3.7.2): the Operations of the Authorizer,
// the channel, and the AccessController for the Method.
func TestPubSubConfigurationSKS_Authorization(t *testing.T) {
	var mu sync.Mutex
	var denied pubsubsec.Operation
	var asked []string
	ks := newKeyService(t, pubsubsec.WithAuthorizer(func(_ context.Context, c *pubsubsec.Caller, op pubsubsec.Operation, gid string) error {
		mu.Lock()
		defer mu.Unlock()
		asked = append(asked, op.String()+" "+gid)
		if op == denied || c.Anonymous() {
			return ua.StatusBadUserAccessDenied
		}
		return nil
	}))
	require.NoError(t, ks.AddSecurityGroup(pubsubsec.SecurityGroupConfig{SecurityGroupID: "in", SecurityPolicyURI: pubsubsec.PolicyURIAes128CTR,
		KeyLifetime: time.Hour, SecurityGroupFolder: []string{"have"}}))
	ac := &denyCalls{}
	// Every session configures PubSub, the users the SKS.
	s := startCfgSKS(t, ks, pubsubsec.KeyPusherConfig{}, server.WithAccessController(ac), server.WithRoleMapper(func(tok ua.IdentityToken) []*ua.NodeID {
		roles := []*ua.NodeID{ua.RoleConfigureAdmin.NodeID()}
		if _, ok := tok.(*ua.UserNameIdentityToken); ok {
			roles = append(roles, ua.RoleSecurityKeyServerAdmin.NodeID())
		}
		return roles
	}))
	require.NoError(t, s.p.AddPushTarget(pubsubsec.PushTarget{ApplicationURI: "urn:have", EndpointURL: "opc.tcp://h:4840",
		SecurityPolicyURI: basic256Sha256, RequestedKeyCount: 3, RetryInterval: time.Minute, Folder: []string{"have"}}))
	_, err := s.p.ConnectSecurityGroup("urn:have", "sg1")
	require.NoError(t, err)
	r := s.remote(t, signAndEncrypt, "alice")

	group := func(name, policy string, folder ...string) *ua.PubSubConfiguration2DataType {
		g := fileGroup(name)
		g.SecurityPolicyURI, g.SecurityGroupFolder, g.KeyLifetime = policy, folder, 3_600_000
		return sgFile(g)
	}
	target := func(uri, folder string, groups ...string) *ua.PubSubConfiguration2DataType {
		x := fileTarget(uri, groups...)
		if folder != "" {
			x.PushTargetFolder = []string{folder}
		}
		return &ua.PubSubConfiguration2DataType{PubSubKeyPushTargets: []*ua.PubSubKeyPushTargetDataType{x}}
	}
	const aes128, aes256 = pubsubsec.PolicyURIAes128CTR, pubsubsec.PolicyURIAes256CTR
	for _, tc := range []struct {
		name  string
		op    ua.PubSubConfigurationRefMask
		cfg   *ua.PubSubConfiguration2DataType
		ops   []pubsubsec.Operation
		calls []uint32
		asked []string
	}{
		{"add", refAdd | refSG, group("n", aes128), []pubsubsec.Operation{pubsubsec.OpAddSecurityGroup},
			[]uint32{id.PublishSubscribeSecurityGroupsAddSecurityGroup}, []string{"AddSecurityGroup n"}},
		{"add in a folder", refAdd | refSG, group("n", aes128, "have"), []pubsubsec.Operation{pubsubsec.OpAddSecurityGroup},
			[]uint32{id.SecurityGroupFolderTypeAddSecurityGroup}, []string{"AddSecurityGroup n"}},
		{"add in a new folder", refAdd | refSG, group("n", aes128, "new"), []pubsubsec.Operation{pubsubsec.OpAddSecurityGroup, pubsubsec.OpConfigureSecurityGroupFolders},
			[]uint32{id.SecurityGroupFolderTypeAddSecurityGroup, id.SecurityGroupFolderTypeAddSecurityGroupFolder}, []string{"AddSecurityGroup n", "ConfigureSecurityGroupFolders "}},
		{"modify", refModify | refSG, group("sg1", aes256), []pubsubsec.Operation{pubsubsec.OpRemoveSecurityGroup, pubsubsec.OpAddSecurityGroup},
			[]uint32{id.PublishSubscribeSecurityGroupsRemoveSecurityGroup, id.PublishSubscribeSecurityGroupsAddSecurityGroup}, []string{"RemoveSecurityGroup sg1", "AddSecurityGroup sg1"}},
		{"modify the policy", refModify | refSG, group("sg1", aes128), []pubsubsec.Operation{pubsubsec.OpInvalidateKeys},
			[]uint32{id.SecurityGroupTypeInvalidateKeys}, []string{"RemoveSecurityGroup sg1", "AddSecurityGroup sg1", "InvalidateKeys sg1"}},
		{"remove", refRemove | refSG, sgFile(fileGroup("sg1")), []pubsubsec.Operation{pubsubsec.OpRemoveSecurityGroup},
			[]uint32{id.PublishSubscribeSecurityGroupsRemoveSecurityGroup}, []string{"RemoveSecurityGroup sg1"}},
		{"remove in a folder", refRemove | refSG, sgFile(fileGroup("in")), []pubsubsec.Operation{pubsubsec.OpRemoveSecurityGroup},
			[]uint32{id.SecurityGroupFolderTypeRemoveSecurityGroup}, []string{"RemoveSecurityGroup in"}},
		{"add target", refAdd | refTarget, target("urn:n", "", "sg1", "in"), []pubsubsec.Operation{pubsubsec.OpConfigurePushTargets, pubsubsec.OpConnectSecurityGroup},
			[]uint32{id.PublishSubscribeKeyPushTargetsAddPushTarget, id.PubSubKeyPushTargetTypeConnectSecurityGroups},
			[]string{"ConfigurePushTargets ", "ConnectSecurityGroup sg1", "ConnectSecurityGroup in"}},
		{"add target in a folder", refAdd | refTarget, target("urn:n", "have"), []pubsubsec.Operation{pubsubsec.OpConfigurePushTargets},
			[]uint32{id.PubSubKeyPushTargetFolderTypeAddPushTarget}, []string{"ConfigurePushTargets "}},
		{"add target in a new folder", refAdd | refTarget, target("urn:n", "new"), []pubsubsec.Operation{pubsubsec.OpConfigurePushTargets},
			[]uint32{id.PubSubKeyPushTargetFolderTypeAddPushTargetFolder}, []string{"ConfigurePushTargets ", "ConfigurePushTargets "}},
		{"modify target", refModify | refTarget, target("urn:have", "", "in"),
			[]pubsubsec.Operation{pubsubsec.OpConfigurePushTargets, pubsubsec.OpConnectSecurityGroup, pubsubsec.OpDisconnectSecurityGroup},
			[]uint32{id.PublishSubscribeKeyPushTargetsAddPushTarget, id.PubSubKeyPushTargetFolderTypeRemovePushTarget,
				id.PubSubKeyPushTargetTypeConnectSecurityGroups, id.PubSubKeyPushTargetTypeDisconnectSecurityGroups},
			[]string{"ConfigurePushTargets ", "ConfigurePushTargets ", "ConnectSecurityGroup in", "DisconnectSecurityGroup sg1"}},
		{"remove target", refRemove | refTarget, target("urn:have", ""), []pubsubsec.Operation{pubsubsec.OpConfigurePushTargets},
			[]uint32{id.PubSubKeyPushTargetFolderTypeRemovePushTarget}, []string{"ConfigurePushTargets "}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			refused := func() {
				t.Helper()
				res := updateResult(t, r, tc.cfg, false, remote.Ref(tc.op, 0, 0, 0, 0))
				require.False(t, res.ChangesApplied)
				require.Equal(t, []ua.StatusCode{ua.StatusBadUserAccessDenied}, res.Results)
			}
			deny := func(op pubsubsec.Operation) {
				mu.Lock()
				defer mu.Unlock()
				denied, asked = op, nil
			}
			for _, op := range tc.ops {
				deny(op)
				refused()
			}
			deny(0)
			for _, m := range tc.calls {
				ac.deny.Store(m)
				refused()
			}
			ac.deny.Store(0)
			deny(0)
			// Refused for another reason, after everything was asked: with a
			// Connection that is not valid nothing is made.
			cfg := *tc.cfg
			cfg.Connections = []*ua.PubSubConnectionDataType{{Name: "invalid"}}
			res := updateResult(t, r, &cfg, true, remote.Ref(tc.op, 0, 0, 0, 0), remote.Ref(refAdd, refConn, 0, 0, 0))
			require.False(t, res.ChangesApplied)
			require.Equal(t, []ua.StatusCode{ua.StatusOK, ua.StatusBadConfigurationError}, res.Results)
			mu.Lock()
			defer mu.Unlock()
			require.Equal(t, tc.asked, asked)
		})
	}

	// "at least a signed communication channel" (§8.5.2, §8.7.2), and a user.
	cfg := group("n", aes128)
	cfg.PubSubKeyPushTargets = []*ua.PubSubKeyPushTargetDataType{fileTarget("urn:n")}
	both := []*ua.PubSubConfigurationRefDataType{remote.Ref(refAdd, refSG, 0, 0, 0), remote.Ref(refAdd, refTarget, 0, 0, 0)}
	// Without a channel that is encrypted there is no file at all: a Method of
	// the application that makes the update is such a call.
	require.Equal(t, ua.StatusOK, s.bridgeAs(t, ua.MessageSecurityModeNone, "alice", func(ctx context.Context) ua.StatusCode {
		res, sc := s.srv.UpdatePubSubConfiguration(ctx, cfg, false, both)
		if sc != ua.StatusOK || !slices.Equal(res.ReferenceResults, []ua.StatusCode{ua.StatusBadSecurityModeInsufficient, ua.StatusBadSecurityModeInsufficient}) {
			return ua.StatusBadUnexpectedError
		}
		return ua.StatusOK
	}))
	res := updateResult(t, s.remote(t, signAndEncrypt, ""), cfg, false, both...)
	require.Equal(t, []ua.StatusCode{ua.StatusBadUserAccessDenied, ua.StatusBadUserAccessDenied}, res.Results)
	res = updateResult(t, r, cfg, false, both...)
	require.Equal(t, []ua.StatusCode{ua.StatusOK, ua.StatusOK}, res.Results)
}

// revertHook is a PubSubConfigurationHook that counts the changes and the
// reverts, and refuses on demand.
type revertHook struct {
	mu               sync.Mutex
	changes, reverts int
	refuse, refuseRv error
}

func (h *revertHook) PubSubConfigurationChanged(ch *server.PubSubChange) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if ch.Revert {
		h.reverts++
		return h.refuseRv
	}
	h.changes++
	return h.refuse
}

func (h *revertHook) HeldPubSubIDs() ([]uint16, []uint16, bool) { return nil, nil, false }

func (h *revertHook) counts() [2]int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return [2]int{h.changes, h.reverts}
}

// memGroups is a SecurityGroupStore that fails on demand.
type memGroups struct {
	mu   sync.Mutex
	fail error
	n    int
}

// writes counts the writes that did not fail.
func (m *memGroups) writes() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.n
}

func (m *memGroups) set(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.fail = err
}
func (*memGroups) LoadSecurityGroups(context.Context) ([]pubsubsec.StoredGroup, error) {
	return nil, nil
}
func (m *memGroups) StoreSecurityGroups(context.Context, []pubsubsec.StoredGroup) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail == nil {
		m.n++
	}
	return m.fail
}

func topFile(uri string, conns ...*ua.PubSubConnectionDataType) *ua.PubSubConfiguration2DataType {
	return &ua.PubSubConfiguration2DataType{
		Connections: conns,
		DefaultSecurityKeyServices: []*ua.EndpointDescription{{EndpointURL: "opc.tcp://sks:4840", Server: &ua.ApplicationDescription{ApplicationURI: uri},
			SecurityMode: ua.MessageSecurityModeSignAndEncrypt}},
	}
}

// TestPubSubConfigurationSKS_Rollback: an update whose SecurityGroups the SKS
// does not store is not made: the runtime, the top-level fields, the store and
// the hook are as before (OPC 10000-14 §9.1.2: one atomic write operation).
func TestPubSubConfigurationSKS_Rollback(t *testing.T) {
	ctx := context.Background()
	groups := &memGroups{}
	ks, err := pubsubsec.OpenKeyService(ctx, groups)
	require.NoError(t, err)
	st, err := pubsubstore.Open(ctx, &fxstore.MemoryStore{}, pubsubstore.Options{Owner: psOwner})
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = st.Close() })
	s := startCfgSKS(t, ks, pubsubsec.KeyPusherConfig{}, server.WithPubSubStore(st))
	hook := &revertHook{}
	s.srv.SetPubSubConfigurationHook(hook)
	r := s.remote(t, signAndEncrypt, "alice")
	url := pubsubUDPURL(t)
	require.True(t, updateResult(t, r, &ua.PubSubConfiguration2DataType{Connections: []*ua.PubSubConnectionDataType{pubsub.UDPConnection("base", url, uint16(1))}},
		true, remote.Ref(refAdd, refConn, 0, 0, 0)).ChangesApplied)
	require.Equal(t, [2]int{1, 0}, hook.counts())
	stored := func() []byte {
		t.Helper()
		cfg, err := st.LoadPubSubConfiguration(ctx, []string{"http://opcfoundation.org/UA/"})
		require.NoError(t, err)
		b, err := ua.Encode(cfg)
		require.NoError(t, err)
		return b
	}
	runtime := func() []byte { return encodedConfig(t, s.srv.PubSub().Configuration()) }
	wantStored, wantRuntime := stored(), runtime()

	file := topFile("urn:sks", pubsub.UDPConnection("new", url, uint16(2)), pubsub.UDPConnection("base", url, uint16(3)))
	file.SecurityGroups = []*ua.SecurityGroupDataType{fileGroup("g")}
	ops := []*ua.PubSubConfigurationRefDataType{remote.Ref(refAdd, refConn, 0, 0, 0), remote.Ref(refModify, refConn, 1, 0, 0), remote.Ref(refAdd, refSG, 0, 0, 0)}
	update := func(want ua.StatusCode) {
		t.Helper()
		_, err := r.UpdateConfiguration(ctx, file, ops, false)
		require.ErrorIs(t, err, want)
	}
	groups.set(errors.New("disk full"))
	update(ua.StatusBadInternalError)
	require.Equal(t, wantStored, stored())
	require.Equal(t, wantRuntime, runtime())
	require.Empty(t, s.srv.PubSubDefaultSecurityKeyServices())
	require.Empty(t, ks.SecurityGroups())
	require.Equal(t, [2]int{2, 1}, hook.counts())

	// The hook or the runtime refuses: the SKS is not asked.
	hook.refuse = ua.StatusBadResourceUnavailable
	groups.set(nil)
	update(ua.StatusBadResourceUnavailable)
	require.Equal(t, wantRuntime, runtime())
	require.Empty(t, ks.SecurityGroups())
	require.Empty(t, s.srv.PubSubDefaultSecurityKeyServices())
	hook.refuse = nil

	// The hook refuses the undo, which is logged: the update is not made.
	groups.set(errors.New("disk full"))
	hook.refuseRv = ua.StatusBadInvalidState
	update(ua.StatusBadInternalError)
	require.Equal(t, wantRuntime, runtime())
	require.Equal(t, wantStored, stored())
	require.Empty(t, ks.SecurityGroups())
	require.Empty(t, s.srv.PubSubDefaultSecurityKeyServices())
	hook.refuseRv = nil

	// Only the SKS.
	groups.set(nil)
	n := hook.counts()
	require.True(t, updateResult(t, r, sgFile(fileGroup("g")), true, remote.Ref(refAdd, refSG, 0, 0, 0)).ChangesApplied)
	require.Equal(t, n, hook.counts(), "the configuration of the runtime did not change")
	require.Len(t, ks.SecurityGroups(), 1)
}

// TestPubSubConfigurationSKS_Revert: the Revert of an update undoes its
// SecurityGroups, push targets and top-level fields too.
func TestPubSubConfigurationSKS_Revert(t *testing.T) {
	t.Parallel()
	ks := newKeyService(t)
	s := startCfgSKS(t, ks, pubsubsec.KeyPusherConfig{})
	url := pubsubUDPURL(t)
	update := func(cfg *ua.PubSubConfiguration2DataType, ops ...*ua.PubSubConfigurationRefDataType) *server.PubSubConfigurationUpdate {
		t.Helper()
		var u *server.PubSubConfigurationUpdate
		require.Equal(t, ua.StatusOK, s.bridge(t, func(ctx context.Context) (sc ua.StatusCode) {
			u, sc = s.srv.UpdatePubSubConfiguration(ctx, cfg, true, ops)
			return sc
		}))
		require.True(t, u.ChangesApplied)
		return u
	}
	file := func() *ua.PubSubConfiguration2DataType {
		f := topFile("urn:sks", pubsub.UDPConnection("c", url, uint16(1)))
		f.SecurityGroups = []*ua.SecurityGroupDataType{{Name: "sg1"}, fileGroup("g")}
		f.PubSubKeyPushTargets = []*ua.PubSubKeyPushTargetDataType{fileTarget("urn:t", "g")}
		return f
	}
	ops := []*ua.PubSubConfigurationRefDataType{remote.Ref(refAdd, refConn, 0, 0, 0), remote.Ref(refRemove, refSG, 0, 0, 0),
		remote.Ref(refAdd, refSG, 0, 0, 1), remote.Ref(refAdd, refTarget, 0, 0, 0)}
	u := update(file(), ops...)
	require.Len(t, s.p.PushTargets(), 1)
	require.Len(t, s.srv.PubSubDefaultSecurityKeyServices(), 1)
	require.NoError(t, u.Revert())
	require.NoError(t, u.Revert(), "only once")
	require.Len(t, ks.SecurityGroups(), 1)
	require.Equal(t, "sg1", ks.SecurityGroups()[0].SecurityGroupID)
	k, err := ks.GetSecurityKeys("sg1", 0, 0)
	require.NoError(t, err)
	require.Equal(t, uint32(3+pubsubsec.DefaultReservedTokenIDs+1), k.FirstTokenID, "new keys after its tombstone: those it had and the reservation")
	require.Empty(t, s.p.PushTargets())
	require.Empty(t, s.srv.PubSubDefaultSecurityKeyServices())
	require.Empty(t, s.srv.PubSub().Configuration().Connections)

	// Changed meanwhile: nothing is reverted.
	u = update(file(), ops...)
	require.NoError(t, ks.RemoveSecurityGroup("g"))
	require.ErrorIs(t, u.Revert(), server.ErrPubSubChanged)
	require.Len(t, s.srv.PubSub().Configuration().Connections, 1)
	f := topFile("urn:other")
	f.PubSubKeyPushTargets = []*ua.PubSubKeyPushTargetDataType{{ApplicationURI: "urn:t"}}
	u = update(f, remote.Ref(refRemove, refTarget, 0, 0, 0))
	u2 := update(topFile("urn:third", pubsub.UDPConnection("c", url, uint16(1))), remote.Ref(refMatch, refConn, 0, 0, 0))
	require.ErrorIs(t, u.Revert(), server.ErrPubSubChanged, "the top-level fields changed")
	require.NoError(t, u2.Revert())
	require.Equal(t, "urn:other", s.srv.PubSubDefaultSecurityKeyServices()[0].Server.ApplicationURI)
	// The KeyPusher was closed.
	tg := &ua.PubSubConfiguration2DataType{PubSubKeyPushTargets: []*ua.PubSubKeyPushTargetDataType{fileTarget("urn:v")}}
	u = update(tg, remote.Ref(refAdd, refTarget, 0, 0, 0))
	require.NoError(t, s.p.Close())
	require.ErrorIs(t, u.Revert(), pubsubsec.ErrPusherClosed)
}

// TestPubSubConfigurationTopLevel: the top-level fields of a file that
// CloseAndUpdate applies (OPC 10000-14 §9.1.3.7.6) are in the address space
// and the file, and over a restart those of the store (§9.1.2). The
// DefaultSecurityKeyServices are those of the groups that have none
// (§6.2.12.4), for SetSecurityKeys (§9.1.3.3) too.
func TestPubSubConfigurationTopLevel(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var err error
	backend := storetest.NewFaulty(&fxstore.MemoryStore{})
	var st *pubsubstore.Store
	start := func() *cfgSKS {
		t.Helper()
		st, err = pubsubstore.Open(ctx, backend, pubsubstore.Options{Owner: psOwner})
		require.NoError(t, err)
		return startCfgSKS(t, newKeyService(t), pubsubsec.KeyPusherConfig{}, server.WithPubSubStore(st))
	}
	s := start()
	hook := &revertHook{}
	s.srv.SetPubSubConfigurationHook(hook)
	alice := connect(t, s.url, basic256Sha256, signAndEncrypt, "alice")
	r := remote.New(alice)
	url := pubsubUDPURL(t)

	s.rings.Add(pubsubsec.NewKeyRing("sg1", pubsubsec.Aes256CTR()))
	k, err := s.ks.GetSecurityKeys("sg1", 0, 0)
	require.NoError(t, err)
	push := func() ua.StatusCode {
		t.Helper()
		return call(t, alice, pubSubID, setKeysID, "sg1", k.SecurityPolicyURI, uint32(1), k.Keys[0], [][]byte{}, 1000.0, 60_000.0).StatusCode
	}
	g := pubsub.ReaderGroup("rg")
	g.SecurityMode, g.SecurityGroupID = ua.MessageSecurityModeSign, "sg1"
	conn := pubsub.UDPConnection("c", url, uint16(1))
	conn.ReaderGroups = []*ua.ReaderGroupDataType{g}
	key := func(n string) *ua.QualifiedName { return &ua.QualifiedName{Name: n} }
	file := topFile(testpki.ClientAppURI, conn)
	file.ConfigurationProperties = []*ua.KeyValuePair{nil, {Value: ua.MustVariant(int32(1))},
		{Key: key("a"), Value: ua.MustVariant(int32(1))}, {Key: key("Password"), Value: ua.MustVariant("pw")}, {Key: key("none")}}
	res := updateResult(t, r, &ua.PubSubConfiguration2DataType{Connections: file.Connections}, true, remote.Ref(refAdd, refConn, 0, 0, 0), remote.Ref(refAdd, refRG, 0, 0, 0))
	require.True(t, res.ChangesApplied)
	require.Equal(t, ua.StatusBadUserAccessDenied, push(), "no SKS")
	n := hook.counts()
	// Nothing but the top-level fields changes.
	match := remote.Ref(refMatch, refConn, 0, 0, 0)
	require.True(t, updateResult(t, r, file, true, match).ChangesApplied)
	require.Equal(t, ua.StatusOK, push())
	require.Equal(t, n, hook.counts())
	require.False(t, updateResult(t, r, file, true, match).ChangesApplied, "the same again")

	props := func(s *cfgSKS) map[string]any {
		t.Helper()
		v, err := connect(t, s.url, basic256Sha256, signAndEncrypt, "alice").Node(nid(id.PublishSubscribeConfigurationProperties)).Value(ctx)
		require.NoError(t, err)
		out := map[string]any{}
		for _, eo := range v.Value().([]*ua.ExtensionObject) {
			p := eo.Value.(*ua.KeyValuePair)
			out[p.Key.Name] = p.Value.Value()
		}
		return out
	}
	require.Equal(t, map[string]any{"a": int32(1), "Password": nil}, props(s))
	// A file that is read and written keeps the property that it hides.
	got, err := r.ReadConfiguration(ctx)
	require.NoError(t, err)
	require.Len(t, got.DefaultSecurityKeyServices, 1)
	require.Len(t, got.ConfigurationProperties, 1)
	require.False(t, updateResult(t, r, got, true, match).ChangesApplied)

	// Merged by key; a null value deletes one. A failed reference without
	// RequireCompleteUpdate does not keep them from being applied, with it it
	// does.
	merge := &ua.PubSubConfiguration2DataType{ConfigurationProperties: []*ua.KeyValuePair{
		{Key: key("a"), Value: ua.MustVariant(nil)}, {Key: key("b"), Value: ua.MustVariant("x")}, {Key: key("gone"), Value: ua.MustVariant(nil)}}}
	require.False(t, updateResult(t, r, merge, true, match).ChangesApplied)
	require.Equal(t, map[string]any{"a": int32(1), "Password": nil}, props(s))
	res = updateResult(t, r, merge, false, match)
	require.True(t, res.ChangesApplied)
	require.Equal(t, []ua.StatusCode{ua.StatusBadInvalidArgument}, res.Results)
	require.Equal(t, map[string]any{"b": "x", "Password": nil}, props(s))

	// A store that refuses them: they are not applied.
	backend.FailApply(storetest.FailNotCommitted)
	_, err = r.UpdateConfiguration(ctx, &ua.PubSubConfiguration2DataType{ConfigurationProperties: []*ua.KeyValuePair{{Key: key("b"), Value: ua.MustVariant("y")}}},
		[]*ua.PubSubConfigurationRefDataType{match}, false)
	require.ErrorIs(t, err, ua.StatusBadInternalError)
	require.Equal(t, map[string]any{"b": "x", "Password": nil}, props(s))

	require.NoError(t, s.srv.Close())
	require.NoError(t, st.Close())
	s = start()
	defer func() { _ = st.Close() }()
	require.Equal(t, map[string]any{"b": "x", "Password": nil}, props(s))
	require.Len(t, s.srv.PubSubDefaultSecurityKeyServices(), 1)
	sks, err := connect(t, s.url, basic256Sha256, signAndEncrypt, "alice").Node(nid(id.PublishSubscribeDefaultSecurityKeyServices)).Value(ctx)
	require.NoError(t, err)
	require.Len(t, sks.Value(), 1)
}

// objectGuard refuses the calls on one Object.
type objectGuard struct {
	mu     sync.Mutex
	object *ua.NodeID
	asked  []string
}

func (*objectGuard) CheckWrite(context.Context, *server.Session, *ua.NodeID) ua.StatusCode {
	return ua.StatusOK
}

func (g *objectGuard) CheckCall(_ context.Context, _ *server.Session, object, method *ua.NodeID) ua.StatusCode {
	g.mu.Lock()
	defer g.mu.Unlock()
	if object.Equal(g.object) {
		g.asked = append(g.asked, method.String())
		return ua.StatusBadLocked
	}
	return ua.StatusOK
}

func (g *objectGuard) guard(object *ua.NodeID) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.object, g.asked = object, nil
}

// TestPubSubConfigurationSKS_Objects: an operation of CloseAndUpdate on a
// SecurityGroup or push target needs what the call of its Method on its Object
// does ("may require different user credentials", OPC 10000-14 §9.1.3.7.2): a Guard
// or the RolePermissions of a folder below the root folder refuse both, also for
// the folders to make in it and what they are for.
func TestPubSubConfigurationSKS_Objects(t *testing.T) {
	ks := newKeyService(t)
	cfg := pubsubsec.SecurityGroupConfig{SecurityGroupID: "in", SecurityPolicyURI: pubsubsec.PolicyURIAes128CTR, KeyLifetime: time.Minute, SecurityGroupFolder: []string{"a", "b"}}
	require.NoError(t, ks.AddSecurityGroup(cfg))
	s := startCfgSKS(t, ks, pubsubsec.KeyPusherConfig{})
	require.NoError(t, s.p.AddPushTarget(pubsubsec.PushTarget{ApplicationURI: "urn:in", EndpointURL: "opc.tcp://h:4840",
		SecurityPolicyURI: basic256Sha256, RequestedKeyCount: 3, RetryInterval: time.Minute, Folder: []string{"a", "b"}}))
	_, err := s.p.ConnectSecurityGroup("urn:in", "sg1")
	require.NoError(t, err)
	g := &objectGuard{}
	s.srv.AddGuard(g)
	r := s.remote(t, signAndEncrypt, "alice")

	group := func(name, policy string, folder ...string) *ua.PubSubConfiguration2DataType {
		x := fileGroup(name)
		x.SecurityPolicyURI, x.SecurityGroupFolder = policy, folder
		return sgFile(x)
	}
	target := func(uri string, groups []string, folder ...string) *ua.PubSubConfiguration2DataType {
		x := fileTarget(uri, groups...)
		x.PushTargetFolder = folder
		return &ua.PubSubConfiguration2DataType{PubSubKeyPushTargets: []*ua.PubSubKeyPushTargetDataType{x}}
	}
	folder, ok := s.sks.SecurityGroupFolderNodeID("a", "b")
	require.True(t, ok)
	inNode := mustGroupNode(t, s, "in")
	ns := folder.Namespace()
	pushFolder, pushNode := ua.NewStringNodeID(ns, "PushTargetFolder/a/b"), ua.NewStringNodeID(ns, "PushTarget/urn:in")
	require.NotNil(t, s.srv.Node(pushFolder))
	require.NotNil(t, s.srv.Node(pushNode))
	const aes128, aes256 = pubsubsec.PolicyURIAes128CTR, pubsubsec.PolicyURIAes256CTR
	root, pushRoot := groupsID, nid(id.PublishSubscribeKeyPushTargets)
	for _, tc := range []struct {
		name   string
		object *ua.NodeID
		op     ua.PubSubConfigurationRefMask
		cfg    *ua.PubSubConfiguration2DataType
		method uint32
	}{
		{"add", folder, refAdd | refSG, group("n", aes128, "a", "b"), id.SecurityGroupFolderTypeAddSecurityGroup},
		{"add in a new folder", folder, refAdd | refSG, group("n", aes128, "a", "b", "c", "d"), id.SecurityGroupFolderTypeAddSecurityGroup},
		{"add in a new folder of the root", root, refAdd | refSG, group("n", aes128, "c"), id.SecurityGroupFolderTypeAddSecurityGroup},
		{"add in the root", root, refAdd | refSG, group("n", aes128), id.PublishSubscribeSecurityGroupsAddSecurityGroup},
		{"move in", folder, refModify | refSG, group("sg1", aes256, "a", "b"), id.SecurityGroupFolderTypeAddSecurityGroup},
		{"move out", folder, refModify | refSG, group("in", aes128), id.SecurityGroupFolderTypeRemoveSecurityGroup},
		{"remove", folder, refRemove | refSG, sgFile(fileGroup("in")), id.SecurityGroupFolderTypeRemoveSecurityGroup},
		{"new keys", inNode, refModify | refSG, group("in", aes256, "a", "b"), id.SecurityGroupTypeInvalidateKeys},
		{"add target", pushFolder, refAdd | refTarget, target("urn:n", nil, "a", "b"), id.PubSubKeyPushTargetFolderTypeAddPushTarget},
		{"add target in a new folder", pushFolder, refAdd | refTarget, target("urn:n", nil, "a", "b", "c"), id.PubSubKeyPushTargetFolderTypeAddPushTarget},
		{"add target in a new folder of the root", pushRoot, refAdd | refTarget, target("urn:n", nil, "c"), id.PubSubKeyPushTargetFolderTypeAddPushTarget},
		{"move target out", pushFolder, refModify | refTarget, target("urn:in", []string{"sg1"}), id.PubSubKeyPushTargetFolderTypeRemovePushTarget},
		{"remove target", pushFolder, refRemove | refTarget, target("urn:in", nil), id.PubSubKeyPushTargetFolderTypeRemovePushTarget},
		{"connect", pushNode, refModify | refTarget, target("urn:in", []string{"sg1", "in"}, "a", "b"), id.PubSubKeyPushTargetTypeConnectSecurityGroups},
		{"disconnect", pushNode, refModify | refTarget, target("urn:in", nil, "a", "b"), id.PubSubKeyPushTargetTypeDisconnectSecurityGroups},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g.guard(tc.object)
			res := updateResult(t, r, tc.cfg, false, remote.Ref(tc.op, 0, 0, 0, 0))
			require.False(t, res.ChangesApplied)
			require.Equal(t, []ua.StatusCode{ua.StatusBadLocked}, res.Results)
			require.Equal(t, []string{nid(tc.method).String()}, g.asked)
			require.Len(t, ks.SecurityGroups(), 2)
			require.Len(t, s.p.PushTargets(), 1)
			g.guard(nil)

			// The RolePermissions of the Object.
			n := s.srv.Node(tc.object)
			set := func(role *ua.NodeID) {
				require.NoError(t, n.SetAttribute(ua.AttributeIDRolePermissions, &ua.DataValue{Value: ua.MustVariant([]*ua.ExtensionObject{
					ua.NewExtensionObject(&ua.RolePermissionType{RoleID: role, Permissions: ^ua.PermissionType(0)}),
				})}))
			}
			set(ua.RoleOperator.NodeID())
			res = updateResult(t, r, tc.cfg, false, remote.Ref(tc.op, 0, 0, 0, 0))
			require.Equal(t, []ua.StatusCode{ua.StatusBadUserAccessDenied}, res.Results)
			set(ua.RoleSecurityKeyServerAdmin.NodeID())
		})
	}
	// Allowed, with the folder to make: nothing was refused for another reason.
	for _, tc := range []struct {
		op  ua.PubSubConfigurationRefMask
		cfg *ua.PubSubConfiguration2DataType
	}{
		{refAdd | refSG, group("n", aes128, "a", "b", "c", "d")},
		{refModify | refSG, group("in", aes256, "a", "b")},
		{refAdd | refTarget, target("urn:n", []string{"n"}, "a", "b", "c")},
		{refModify | refTarget, target("urn:in", []string{"in"}, "a", "b")},
	} {
		res := updateResult(t, r, tc.cfg, false, remote.Ref(tc.op, 0, 0, 0, 0))
		require.Equal(t, []ua.StatusCode{ua.StatusOK}, res.Results)
	}
}
