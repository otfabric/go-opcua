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

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/pubsub/remote"
	pubsubsec "github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/pubsub/sks"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

func ns0(n uint32) *ua.NodeID { return ua.NewNumericNodeID(0, n) }

var (
	pushRootID      = ns0(id.PublishSubscribeKeyPushTargets)
	rootAddTarget   = ns0(id.PublishSubscribeKeyPushTargetsAddPushTarget)
	rootRemove      = ns0(id.PublishSubscribeKeyPushTargetsRemovePushTarget)
	addTargetID     = ns0(id.PubSubKeyPushTargetFolderTypeAddPushTarget)
	removeTargetID  = ns0(id.PubSubKeyPushTargetFolderTypeRemovePushTarget)
	addPushFolderID = ns0(id.PubSubKeyPushTargetFolderTypeAddPushTargetFolder)
	rmPushFolderID  = ns0(id.PubSubKeyPushTargetFolderTypeRemovePushTargetFolder)
	connectID       = ns0(id.PubSubKeyPushTargetTypeConnectSecurityGroups)
	disconnectID    = ns0(id.PubSubKeyPushTargetTypeDisconnectSecurityGroups)
	triggerID       = ns0(id.PubSubKeyPushTargetTypeTriggerKeyUpdate)
)

// pushSKS is an SKS server with the push model and a Dial that the test
// decides about.
type pushSKS struct {
	*sksServer
	ks *pubsubsec.KeyService
	p  *pubsubsec.KeyPusher
}

type nopSession struct{ sets chan<- string }

func (s nopSession) SetSecurityKeys(_ context.Context, g string, _ *pubsubsec.SecurityKeys) error {
	s.sets <- g
	return nil
}
func (nopSession) Close(context.Context) error { return nil }

func startPushSKS(t *testing.T, dial func(context.Context, pubsubsec.PushTarget) (pubsubsec.PushSession, error), opts ...pubsubsec.Option) *pushSKS {
	t.Helper()
	ks := newKeyService(t, opts...)
	p, err := pubsubsec.NewKeyPusher(ks, pubsubsec.KeyPusherConfig{Dial: dial})
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = p.Close() })
	return &pushSKS{sksServer: startSKSWith(t, ks, []server.SKSOption{server.SKSKeyPusher(p)}), ks: ks, p: p}
}

func noDial(context.Context, pubsubsec.PushTarget) (pubsubsec.PushSession, error) {
	return nil, errors.New("no network")
}

func targetArgs(uri string) []any {
	return []any{uri, "opc.tcp://host:4840", basic256Sha256, ua.NewExtensionObject(&ua.UserTokenPolicy{PolicyID: "anon"}), uint16(3), float64(60_000)}
}

func addTarget(t *testing.T, c *opcua.Client, folder *ua.NodeID, uri string) *ua.NodeID {
	t.Helper()
	res := call(t, c, folder, addTargetID, targetArgs(uri)...)
	require.Equal(t, ua.StatusOK, res.StatusCode)
	n, ok := res.OutputArguments[0].Value().(*ua.NodeID)
	require.True(t, ok)
	return n
}

func prop(t *testing.T, c *opcua.Client, obj *ua.NodeID, name string) any {
	t.Helper()
	dv, err := c.Node(ua.NewStringNodeID(obj.Namespace(), obj.StringID()+"/"+name)).Attribute(context.Background(), ua.AttributeIDValue)
	require.NoError(t, err)
	return dv.Value()
}

// refs returns the targets of the references of a node.
func refs(t *testing.T, c *opcua.Client, n *ua.NodeID, refType uint32, dir ua.BrowseDirection) []string {
	t.Helper()
	out := []string{}
	rs, err := c.Node(n).References(context.Background(), refType, dir, ua.NodeClassAll, false)
	require.NoError(t, err)
	for _, r := range rs {
		out = append(out, r.NodeID.NodeID.String())
	}
	return out
}

func results(t *testing.T, res *ua.CallMethodResult) []ua.StatusCode {
	t.Helper()
	require.Equal(t, ua.StatusOK, res.StatusCode)
	st, ok := res.OutputArguments[0].Value().([]ua.StatusCode)
	require.True(t, ok)
	return st
}

// TestSKSPush_Model: the address space and the Methods of the push model
// (OPC 10000-14 §8.6, §8.7), over a signed and an encrypted channel.
func TestSKSPush_Model(t *testing.T) {
	sets := make(chan string, 16)
	s := startPushSKS(t, func(context.Context, pubsubsec.PushTarget) (pubsubsec.PushSession, error) {
		return nopSession{sets}, nil
	})
	alice := connect(t, s.url, basic256Sha256, ua.MessageSecurityModeSign, "alice")

	// AddPushTarget with the NodeIds of the instance and of the type.
	args := targetArgs("urn:a")
	res := call(t, alice, pushRootID, rootAddTarget, args...)
	require.Equal(t, ua.StatusOK, res.StatusCode)
	a := res.OutputArguments[0].Value().(*ua.NodeID)
	res = call(t, alice, pushRootID, addTargetID, args...)
	require.Equal(t, ua.StatusGoodDataIgnored, res.StatusCode)
	require.Equal(t, a, res.OutputArguments[0].Value())
	args[4] = uint16(4)
	require.Equal(t, ua.StatusBadNodeIDExists, call(t, alice, pushRootID, addTargetID, args...).StatusCode)

	require.Equal(t, "urn:a", prop(t, alice, a, "ApplicationUri"))
	require.Equal(t, "opc.tcp://host:4840", prop(t, alice, a, "EndpointUrl"))
	require.Equal(t, basic256Sha256, prop(t, alice, a, "SecurityPolicyUri"))
	require.Equal(t, uint16(3), prop(t, alice, a, "RequestedKeyCount"))
	require.Equal(t, float64(60_000), prop(t, alice, a, "RetryInterval"))
	eo, ok := prop(t, alice, a, "UserTokenType").(*ua.ExtensionObject)
	require.True(t, ok)
	require.Equal(t, "anon", eo.Value.(*ua.UserTokenPolicy).PolicyID)
	for _, name := range []string{"LastPushExecutionTime", "LastPushErrorTime"} {
		require.True(t, prop(t, alice, a, name).(time.Time).IsZero(), name)
	}
	require.Equal(t, []string{ns0(id.PubSubKeyPushTargetType).String()}, refs(t, alice, a, id.HasTypeDefinition, ua.BrowseDirectionForward))
	require.ElementsMatch(t, []string{connectID.String(), disconnectID.String(), triggerID.String()}, refs(t, alice, a, id.HasComponent, ua.BrowseDirectionForward))
	require.Contains(t, refs(t, alice, pushRootID, id.HasComponent, ua.BrowseDirectionForward), a.String())

	// ConnectSecurityGroups: the first push, and a result per NodeId.
	sg, ok := s.sks.SecurityGroupNodeID("sg1")
	require.True(t, ok)
	ids := []*ua.NodeID{sg, pubSubID, ua.NewStringNodeID(9, "none")}
	require.Equal(t, []ua.StatusCode{ua.StatusOK, ua.StatusBadNodeIDInvalid, ua.StatusBadNodeIDUnknown},
		results(t, call(t, alice, a, connectID, ids)))
	require.Equal(t, "sg1", <-sets)
	require.Equal(t, []string{sg.String()}, refs(t, alice, a, id.HasPushedSecurityGroup, ua.BrowseDirectionForward))
	require.Equal(t, []string{a.String()}, refs(t, alice, sg, id.HasPushedSecurityGroup, ua.BrowseDirectionInverse),
		"the inverse Reference (§8.6.6)")
	require.Equal(t, []ua.StatusCode{ua.StatusGoodEntryReplaced}, results(t, call(t, alice, a, connectID, []*ua.NodeID{sg})))
	require.Equal(t, "sg1", <-sets)
	require.Eventually(t, func() bool { return !prop(t, alice, a, "LastPushExecutionTime").(time.Time).IsZero() }, 10*time.Second, 5*time.Millisecond)
	require.Equal(t, ua.StatusOK, call(t, alice, a, triggerID).StatusCode)
	require.Equal(t, "sg1", <-sets)
	require.Equal(t, []ua.StatusCode{ua.StatusOK, ua.StatusBadNodeIDInvalid, ua.StatusBadNodeIDUnknown},
		results(t, call(t, alice, a, disconnectID, ids)))
	require.Empty(t, refs(t, alice, a, id.HasPushedSecurityGroup, ua.BrowseDirectionForward))
	require.Empty(t, refs(t, alice, sg, id.HasPushedSecurityGroup, ua.BrowseDirectionInverse))
	require.Equal(t, []ua.StatusCode{ua.StatusOK}, results(t, call(t, alice, a, disconnectID, []*ua.NodeID{sg})), "not connected")
	require.Empty(t, results(t, call(t, alice, a, connectID, []*ua.NodeID{})))

	// Folders.
	res = call(t, alice, pushRootID, addPushFolderID, "line")
	require.Equal(t, ua.StatusOK, res.StatusCode)
	line := res.OutputArguments[0].Value().(*ua.NodeID)
	require.Equal(t, []string{line.String()}, refs(t, alice, pushRootID, id.Organizes, ua.BrowseDirectionForward))
	require.Len(t, refs(t, alice, line, id.HasComponent, ua.BrowseDirectionForward), 4, "the Methods of the folder")
	require.Equal(t, ua.StatusBadBrowseNameDuplicated, call(t, alice, pushRootID, addPushFolderID, "line").StatusCode)
	res = call(t, alice, pushRootID, addPushFolderID, "")
	require.Equal(t, ua.StatusBadInvalidArgument, res.StatusCode)
	require.Equal(t, []ua.StatusCode{ua.StatusBadOutOfRange}, res.InputArgumentResults)
	res = call(t, alice, line, addPushFolderID, "cell")
	require.Equal(t, ua.StatusOK, res.StatusCode)
	cell := res.OutputArguments[0].Value().(*ua.NodeID)
	b := addTarget(t, alice, cell, "urn:b")
	require.Equal(t, ua.StatusBadNodeIDExists, call(t, alice, line, addTargetID, targetArgs("urn:b")...).StatusCode, "in another folder")
	st, ok := s.p.PushTarget("urn:b")
	require.True(t, ok)
	require.Equal(t, []string{"line", "cell"}, st.Folder)

	// RemovePushTarget.
	require.Equal(t, ua.StatusBadNodeIDUnknown, call(t, alice, line, removeTargetID, b).StatusCode, "in another folder")
	require.Equal(t, ua.StatusBadNodeIDInvalid, call(t, alice, line, removeTargetID, pubSubID).StatusCode)
	require.Equal(t, ua.StatusBadNodeIDUnknown, call(t, alice, line, removeTargetID, ua.NewStringNodeID(9, "none")).StatusCode)
	require.Equal(t, ua.StatusOK, call(t, alice, pushRootID, rootRemove, a).StatusCode)
	require.Equal(t, ua.StatusBadNodeIDUnknown, call(t, alice, a, triggerID).StatusCode)
	require.NotContains(t, refs(t, alice, pushRootID, id.HasComponent, ua.BrowseDirectionForward), a.String())

	// RemovePushTargetFolder, "recursively".
	require.Equal(t, ua.StatusBadNodeIDUnknown, call(t, alice, pushRootID, rmPushFolderID, cell).StatusCode, "not of this folder")
	require.Equal(t, ua.StatusBadNodeIDUnknown, call(t, alice, pushRootID, rmPushFolderID, pushRootID).StatusCode)
	require.Equal(t, ua.StatusBadNodeIDUnknown, call(t, alice, pushRootID, rmPushFolderID, pubSubID).StatusCode)
	require.Equal(t, ua.StatusOK, call(t, alice, pushRootID, rmPushFolderID, line).StatusCode)
	require.Empty(t, s.p.PushTargets())
	require.Empty(t, s.p.Folders())
	for _, n := range []*ua.NodeID{line, cell, b} {
		require.Nil(t, s.srv.Node(n), n.String())
	}
	require.Empty(t, refs(t, alice, pushRootID, id.Organizes, ua.BrowseDirectionForward))
}

// TestSKSPush_Arguments: Bad_InvalidArgument with a result per argument
// (§8.7.2), and the default of UserTokenType.
func TestSKSPush_Arguments(t *testing.T) {
	s := startPushSKS(t, noDial)
	alice := connect(t, s.url, basic256Sha256, signAndEncrypt, "alice")
	for name, c := range map[string]struct {
		i int
		v any
	}{
		"ApplicationUri":    {0, ""},
		"EndpointUrl":       {1, "http://host"},
		"SecurityPolicyUri": {2, ua.SecurityPolicyURINone},
		"UserTokenType":     {3, ua.NewExtensionObject(&ua.UserTokenPolicy{TokenType: ua.UserTokenTypeUserName})},
		"RequestedKeyCount": {4, uint16(2)},
		"RetryInterval":     {5, float64(1)},
		"RetryInterval NaN": {5, math.NaN()},
		"RetryInterval -1":  {5, float64(-1)},
		"a long name":       {0, strings.Repeat("x", 513)},
	} {
		args := targetArgs("urn:x")
		args[c.i] = c.v
		res := call(t, alice, pushRootID, addTargetID, args...)
		require.Equal(t, ua.StatusBadInvalidArgument, res.StatusCode, name)
		want := make([]ua.StatusCode, 6)
		want[c.i] = ua.StatusBadOutOfRange
		require.Equal(t, want, res.InputArgumentResults, name)
	}
	// Another Structure than the UserTokenPolicy.
	args := targetArgs("urn:x")
	args[3] = ua.NewExtensionObject(&ua.Range{})
	res := call(t, alice, pushRootID, addTargetID, args...)
	require.Equal(t, ua.StatusBadInvalidArgument, res.StatusCode)
	require.Equal(t, ua.StatusBadTypeMismatch, res.InputArgumentResults[3])
	require.Empty(t, s.p.PushTargets())

	args = targetArgs("urn:x")
	args[3] = ua.NewExtensionObject(nil)
	require.Equal(t, ua.StatusOK, call(t, alice, pushRootID, addTargetID, args...).StatusCode)
	require.Equal(t, ua.StatusGoodDataIgnored, call(t, alice, pushRootID, addTargetID, args...).StatusCode)
	st, ok := s.p.PushTarget("urn:x")
	require.True(t, ok)
	require.Equal(t, ua.UserTokenTypeAnonymous, st.UserTokenType.TokenType)
}

// TestSKSPush_Access: "at least a signed communication channel", and the
// Authorizer of the KeyService, which is asked for every SecurityGroup.
func TestSKSPush_Access(t *testing.T) {
	var deny []pubsubsec.Operation
	s := startPushSKS(t, noDial, pubsubsec.WithAuthorizer(func(_ context.Context, c *pubsubsec.Caller, op pubsubsec.Operation, g string) error {
		for _, d := range deny {
			if op == d && (g == "sg1" || g == "") {
				return ua.StatusBadUserAccessDenied
			}
		}
		return pubsubsec.DefaultAuthorizer(context.Background(), c, op, g)
	}))
	alice := connect(t, s.url, basic256Sha256, signAndEncrypt, "alice")
	tgt := addTarget(t, alice, pushRootID, "urn:a")
	sg, _ := s.sks.SecurityGroupNodeID("sg1")
	res := call(t, alice, pushRootID, addPushFolderID, "f")
	require.Equal(t, ua.StatusOK, res.StatusCode)
	folder := res.OutputArguments[0].Value().(*ua.NodeID)
	calls := map[string]func(c *opcua.Client) ua.StatusCode{
		"AddPushTarget": func(c *opcua.Client) ua.StatusCode {
			return call(t, c, pushRootID, addTargetID, targetArgs("urn:b")...).StatusCode
		},
		"AddPushTarget, f": func(c *opcua.Client) ua.StatusCode {
			return call(t, c, folder, addTargetID, targetArgs("urn:b")...).StatusCode
		},
		"RemovePushTarget":    func(c *opcua.Client) ua.StatusCode { return call(t, c, pushRootID, removeTargetID, tgt).StatusCode },
		"AddPushTargetFolder": func(c *opcua.Client) ua.StatusCode { return call(t, c, pushRootID, addPushFolderID, "g").StatusCode },
		"RemovePushTargetFolder": func(c *opcua.Client) ua.StatusCode {
			return call(t, c, pushRootID, rmPushFolderID, folder).StatusCode
		},
		"ConnectSecurityGroups": func(c *opcua.Client) ua.StatusCode {
			return call(t, c, tgt, connectID, []*ua.NodeID{sg}).StatusCode
		},
		"ConnectSecurityGroups, none": func(c *opcua.Client) ua.StatusCode {
			return call(t, c, tgt, connectID, []*ua.NodeID{}).StatusCode
		},
		"DisconnectSecurityGroups": func(c *opcua.Client) ua.StatusCode {
			return call(t, c, tgt, disconnectID, []*ua.NodeID{sg}).StatusCode
		},
		"TriggerKeyUpdate": func(c *opcua.Client) ua.StatusCode { return call(t, c, tgt, triggerID).StatusCode },
	}
	plain := connect(t, s.url, ua.SecurityPolicyURINone, ua.MessageSecurityModeNone, "alice")
	anon := connect(t, s.url, basic256Sha256, signAndEncrypt, "")
	deny = []pubsubsec.Operation{pubsubsec.OpConfigurePushTargets, pubsubsec.OpConnectSecurityGroup, pubsubsec.OpDisconnectSecurityGroup}
	for name, f := range calls {
		require.Equal(t, ua.StatusBadSecurityModeInsufficient, f(plain), name)
		require.Equal(t, ua.StatusBadUserAccessDenied, f(anon), name)
		require.Equal(t, ua.StatusBadUserAccessDenied, f(alice), name)
	}
	require.Len(t, s.p.PushTargets(), 1)
	require.Equal(t, [][]string{{"f"}}, s.p.Folders())
}

// TestSKSPush_GoAPI: the address space follows the KeyPusher.
func TestSKSPush_GoAPI(t *testing.T) {
	ks := newKeyService(t)
	p, err := pubsubsec.NewKeyPusher(ks, pubsubsec.KeyPusherConfig{Dial: noDial})
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = p.Close() })
	tgt := pubsubsec.PushTarget{
		ApplicationURI: "urn:a", EndpointURL: "opc.tcp://host:4840", SecurityPolicyURI: basic256Sha256,
		RequestedKeyCount: 5, RetryInterval: time.Hour, Folder: []string{"f"},
	}
	require.NoError(t, p.AddPushTarget(tgt))
	_, err = p.ConnectSecurityGroup("urn:a", "sg1")
	require.NoError(t, err)
	s := startSKSWith(t, ks, []server.SKSOption{server.SKSKeyPusher(p)})
	alice := connect(t, s.url, basic256Sha256, signAndEncrypt, "alice")

	folders := refs(t, alice, pushRootID, id.Organizes, ua.BrowseDirectionForward)
	require.Len(t, folders, 1)
	fid, err := ua.ParseNodeID(folders[0])
	require.NoError(t, err)
	var a *ua.NodeID
	for _, r := range refs(t, alice, fid, id.HasComponent, ua.BrowseDirectionForward) {
		if strings.Contains(r, "PushTarget/") {
			a, err = ua.ParseNodeID(r)
			require.NoError(t, err)
		}
	}
	require.NotNil(t, a)
	sg, _ := s.sks.SecurityGroupNodeID("sg1")
	require.Equal(t, []string{sg.String()}, refs(t, alice, a, id.HasPushedSecurityGroup, ua.BrowseDirectionForward))
	require.Eventually(t, func() bool { return !prop(t, alice, a, "LastPushErrorTime").(time.Time).IsZero() }, 10*time.Second, 5*time.Millisecond)

	// A removed SecurityGroup is disconnected.
	require.NoError(t, ks.RemoveSecurityGroup("sg1"))
	require.Empty(t, refs(t, alice, a, id.HasPushedSecurityGroup, ua.BrowseDirectionForward))
	// A group added with the model in place.
	require.NoError(t, ks.AddSecurityGroup(pubsubsec.SecurityGroupConfig{SecurityGroupID: "sg2", SecurityPolicyURI: pubsubsec.PolicyURIAes256CTR, KeyLifetime: time.Hour}))
	_, err = p.ConnectSecurityGroup("urn:a", "sg2")
	require.NoError(t, err)
	require.Len(t, refs(t, alice, a, id.HasPushedSecurityGroup, ua.BrowseDirectionForward), 1)

	// Changes reach a MonitoredItem of the time of the last error.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	notifs := make(chan *opcua.PublishNotificationData, 16)
	sub, err := alice.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: 20 * time.Millisecond}, notifs)
	require.NoError(t, err)
	_, err = sub.Monitor(ctx, ua.TimestampsToReturnBoth, opcua.NewMonitoredItemCreateRequestWithDefaults(
		ua.NewStringNodeID(a.Namespace(), a.StringID()+"/LastPushErrorTime"), ua.AttributeIDValue, 1))
	require.NoError(t, err)
	before := prop(t, alice, a, "LastPushErrorTime").(time.Time)
	// The clock of Windows moves in steps of up to 16 ms: an error in the same
	// one is no change of the value.
	require.Eventually(t, func() bool { return time.Since(before) > 20*time.Millisecond }, 10*time.Second, time.Millisecond)
	require.NoError(t, p.TriggerKeyUpdate("urn:a"))
	for done := false; !done; {
		select {
		case n := <-notifs:
			if dc, ok := n.Value.(*ua.DataChangeNotification); ok {
				for _, mi := range dc.MonitoredItems {
					at, _ := mi.Value.Value.Value().(time.Time)
					done = done || at.After(before)
				}
			}
		case <-ctx.Done():
			t.Fatal("no data change of LastPushErrorTime")
		}
	}

	// A target that was removed and added with other arguments in one
	// change of the model.
	require.NoError(t, p.RemovePushTarget("urn:a"))
	tgt.RequestedKeyCount = 9
	require.NoError(t, p.AddPushTarget(tgt))
	require.Equal(t, uint16(9), prop(t, alice, a, "RequestedKeyCount"))

	// An OnChange function of the application runs on the lane of the
	// KeyPusher, after the Method returned: what it removes is gone later.
	cancelP := p.OnChange(func(uri string) {
		if uri == "urn:z" {
			_ = p.RemovePushTarget(uri)
		}
		_ = p.RemoveFolder("z")
	})
	require.Equal(t, ua.StatusOK, call(t, alice, pushRootID, addTargetID, targetArgs("urn:z")...).StatusCode)
	require.Eventually(t, func() bool { _, ok := p.PushTarget("urn:z"); return !ok }, 10*time.Second, time.Millisecond)
	require.Equal(t, ua.StatusOK, call(t, alice, pushRootID, addPushFolderID, "z").StatusCode)
	require.Eventually(t, func() bool {
		for _, f := range p.Folders() {
			if len(f) == 1 && f[0] == "z" {
				return false
			}
		}
		return true
	}, 10*time.Second, time.Millisecond)
	cancelP()
	cancelG := ks.OnChange(func(ev pubsubsec.GroupEvent) {
		if ev.Added {
			_ = ks.RemoveSecurityGroup(ev.Config.SecurityGroupID)
		}
	})
	require.Equal(t, ua.StatusBadInternalError, call(t, alice, groupsID, addGroupID, "z", 1000.0, pubsubsec.PolicyURIAes128CTR, uint32(0), uint32(0)).StatusCode)
	cancelG()

	require.NoError(t, p.Close())
	require.Equal(t, ua.StatusBadInvalidState, call(t, alice, pushRootID, addTargetID, targetArgs("urn:y")...).StatusCode)
	require.Equal(t, ua.StatusBadInvalidState, call(t, alice, pushRootID, addPushFolderID, "y").StatusCode)
}

// TestSKSClosed: on a closed SecurityKeyService the Methods that change it are
// Bad_NotSupported (OPC 10000-4 §5.12.2.4 Table 61), for every caller, and change
// nothing; those of the keys go on.
func TestSKSClosed(t *testing.T) {
	t.Parallel()
	ks := newKeyService(t)
	p, err := pubsubsec.NewKeyPusher(ks, pubsubsec.KeyPusherConfig{Dial: noDial})
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = p.Close() })
	s := startSKSServer(t, ks, []server.Option{server.WithPubSub(nil)}, []server.SKSOption{server.SKSKeyPusher(p)})
	alice := connect(t, s.url, basic256Sha256, signAndEncrypt, "alice")
	groupArgs := func(name string) []any {
		return []any{name, 1000.0, pubsubsec.PolicyURIAes128CTR, uint32(0), uint32(0)}
	}
	made := func(obj, method *ua.NodeID, out int, args ...any) *ua.NodeID {
		t.Helper()
		res := call(t, alice, obj, method, args...)
		require.Equal(t, ua.StatusOK, res.StatusCode)
		return res.OutputArguments[out].Value().(*ua.NodeID)
	}
	folder := made(groupsID, addFolderID, 0, "f")
	sg := made(folder, folderAddID, 1, groupArgs("g")...)
	other, _ := s.sks.SecurityGroupNodeID("sg1")
	pushFolder := made(pushRootID, addPushFolderID, 0, "pf")
	target := addTarget(t, alice, pushFolder, "urn:a")
	require.Equal(t, ua.StatusOK, call(t, alice, target, connectID, []*ua.NodeID{sg}).StatusCode)

	// state is what the Methods change, in the services and in the address space.
	state := func() any {
		cfg, err := remote.New(alice).ReadConfiguration(context.Background())
		require.NoError(t, err)
		type tgt struct {
			uri    string
			groups []string
		}
		var ts []tgt
		for _, x := range p.PushTargets() {
			ts = append(ts, tgt{x.ApplicationURI, x.SecurityGroups})
		}
		nodes := [][]string{
			refs(t, alice, groupsID, id.Organizes, ua.BrowseDirectionForward), refs(t, alice, groupsID, id.HasComponent, ua.BrowseDirectionForward),
			refs(t, alice, folder, id.HasComponent, ua.BrowseDirectionForward), refs(t, alice, folder, id.Organizes, ua.BrowseDirectionForward),
			refs(t, alice, pushRootID, id.Organizes, ua.BrowseDirectionForward), refs(t, alice, pushRootID, id.HasComponent, ua.BrowseDirectionForward),
			refs(t, alice, pushFolder, id.HasComponent, ua.BrowseDirectionForward), refs(t, alice, pushFolder, id.Organizes, ua.BrowseDirectionForward),
			refs(t, alice, target, id.HasPushedSecurityGroup, ua.BrowseDirectionForward),
		}
		return []any{cfg, ks.SecurityGroups(), ts, p.Folders(), nodes}
	}
	s.sks.Close()
	before := state()
	bob := connect(t, s.url, basic256Sha256, signAndEncrypt, "bob")
	for name, m := range map[string]struct {
		obj, method *ua.NodeID
		args        []any
	}{
		"AddSecurityGroup":                          {groupsID, addGroupID, groupArgs("x")},
		"AddSecurityGroup, exists":                  {groupsID, addGroupID, groupArgs("g")},
		"AddSecurityGroup of a folder":              {folder, folderAddID, groupArgs("x")},
		"RemoveSecurityGroup":                       {groupsID, removeGroupID, []any{other}},
		"RemoveSecurityGroup of a folder":           {folder, folderRemoveID, []any{sg}},
		"AddSecurityGroupFolder":                    {groupsID, addFolderID, []any{"x"}},
		"AddSecurityGroupFolder of a folder":        {folder, addFolderID, []any{"x"}},
		"RemoveSecurityGroupFolder":                 {groupsID, removeFolderID, []any{folder}},
		"AddPushTarget":                             {pushRootID, rootAddTarget, targetArgs("urn:x")},
		"AddPushTarget, exists":                     {pushFolder, addTargetID, targetArgs("urn:a")},
		"RemovePushTarget":                          {pushRootID, rootRemove, []any{target}},
		"RemovePushTarget of a folder":              {pushFolder, removeTargetID, []any{target}},
		"AddPushTargetFolder":                       {pushRootID, addPushFolderID, []any{"x"}},
		"AddPushTargetFolder of a folder":           {pushFolder, addPushFolderID, []any{"x"}},
		"RemovePushTargetFolder":                    {pushRootID, rmPushFolderID, []any{pushFolder}},
		"ConnectSecurityGroups":                     {target, connectID, []any{[]*ua.NodeID{other}}},
		"DisconnectSecurityGroups":                  {target, disconnectID, []any{[]*ua.NodeID{sg}}},
		"AddSecurityGroup, an argument not allowed": {groupsID, addGroupID, groupArgs("")},
	} {
		require.Equal(t, ua.StatusBadNotSupported, call(t, alice, m.obj, m.method, m.args...).StatusCode, name)
		require.NotEqual(t, ua.StatusOK, call(t, bob, m.obj, m.method, m.args...).StatusCode, name)
		require.Equal(t, before, state(), name)
	}

	first := func() uint32 {
		k, err := ks.GetSecurityKeys("g", 0, 1)
		require.NoError(t, err)
		return k.FirstTokenID
	}
	token := first()
	for _, m := range []*ua.NodeID{invalidateID, rotateID} {
		require.Equal(t, ua.StatusOK, call(t, alice, sg, m).StatusCode)
		require.Greater(t, first(), token)
		token = first()
	}
	require.Equal(t, ua.StatusOK, call(t, alice, target, triggerID).StatusCode)
	require.Equal(t, ua.StatusOK, call(t, alice, pubSubID, getGroupID, "g").StatusCode)
	require.Equal(t, ua.StatusOK, call(t, alice, pubSubID, getKeysID, "g", uint32(0), uint32(1)).StatusCode)
}

// TestSKSCloseDuringMethod: a Method that began before Close ends as it would
// have, with its node and in the file, and Close ends with it.
func TestSKSCloseDuringMethod(t *testing.T) {
	ks := newKeyService(t)
	var s *sksServer
	ks.OnChange(func(pubsubsec.GroupEvent) { s.sks.Close() })
	s = startSKSServer(t, ks, []server.Option{server.WithPubSub(nil)}, nil)
	alice := connect(t, s.url, basic256Sha256, signAndEncrypt, "alice")
	res := call(t, alice, groupsID, addGroupID, "g", 1000.0, pubsubsec.PolicyURIAes128CTR, uint32(0), uint32(0))
	require.Equal(t, ua.StatusOK, res.StatusCode)
	require.NotNil(t, s.srv.Node(res.OutputArguments[1].Value().(*ua.NodeID)))
	cfg, err := remote.New(alice).ReadConfiguration(context.Background())
	require.NoError(t, err)
	require.Len(t, cfg.SecurityGroups, 2)
	require.Equal(t, ua.StatusBadNotSupported, call(t, alice, groupsID, removeGroupID, res.OutputArguments[1].Value()).StatusCode)
	require.NoError(t, ks.AddSecurityGroup(pubsubsec.SecurityGroupConfig{SecurityGroupID: "late", SecurityPolicyURI: pubsubsec.PolicyURIAes128CTR, KeyLifetime: time.Second}))
	_, ok := s.sks.SecurityGroupNodeID("late")
	require.False(t, ok, "detached")
}

func TestSKSKeyPusher_OtherKeyService(t *testing.T) {
	p, err := pubsubsec.NewKeyPusher(newKeyService(t), pubsubsec.KeyPusherConfig{Dial: noDial})
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = p.Close() })
	srv, err := server.New(server.EndPoint("localhost", 0))
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = srv.Close() })
	_, err = srv.EnableSecurityKeyService(newKeyService(t), server.SKSKeyPusher(p))
	require.Error(t, err)
}

// TestSKSPush_EndToEnd: a client adds a push target and connects a
// SecurityGroup on the SKS; the SKS pushes the keys to a second server over
// a SignAndEncrypt channel, as Anonymous with its application identity,
// which the target grants the Role SecurityKeyServerPush (§8.6.1, §8.8).
func TestSKSPush_EndToEnd(t *testing.T) {
	t.Parallel()
	pki, err := testpki.Get()
	require.NoError(t, err)
	role := ua.RoleSecurityKeyServerPush.NodeID()
	target, err := server.New(
		server.EndPoint("localhost", 0),
		server.Certificate(pki.ServerCert),
		server.PrivateKey(pki.ServerKey),
		server.EnableSecurity(basic256Sha256, signAndEncrypt),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous),
		server.WithClientCertificateTrustList(pki.ClientCert),
		server.WithRoleManagement(server.RoleManagement{}),
	)
	require.NoError(t, err)
	rings := &pubsubsec.KeyRings{}
	require.NoError(t, target.EnableSecurityKeyPush(rings, server.SKSAuthorizer(pubsubsec.RequireRoles(role))))
	require.NoError(t, target.Start(context.Background()))
	cleanup.Register(t, func() { _ = target.Close() })
	policy, err := pubsubsec.PolicyByURI(pubsubsec.PolicyURIAes256CTR)
	require.NoError(t, err)
	ring := pubsubsec.NewKeyRing("sg1", policy)
	rings.Add(ring)

	d := &sks.PushDialer{
		Options:     []opcua.Option{opcua.Certificate(pki.ClientCert), opcua.PrivateKey(pki.ClientKey), opcua.TrustedCertificates(pki.ServerCertX509)},
		Certificate: pki.ClientCert,
	}
	s := startPushSKS(t, d.Dial)
	alice := connect(t, s.url, basic256Sha256, signAndEncrypt, "alice")
	args := targetArgs(testpki.ServerAppURI)
	args[1], args[5] = fmt.Sprintf("opc.tcp://localhost:%d", target.Port()), float64(100)
	res := call(t, alice, pushRootID, rootAddTarget, args...)
	require.Equal(t, ua.StatusOK, res.StatusCode)
	a := res.OutputArguments[0].Value().(*ua.NodeID)
	sg, _ := s.sks.SecurityGroupNodeID("sg1")
	require.Equal(t, []ua.StatusCode{ua.StatusOK}, results(t, call(t, alice, a, connectID, []*ua.NodeID{sg})))

	// Without the Role the push fails, and is tried again.
	require.Eventually(t, func() bool { return !prop(t, alice, a, "LastPushErrorTime").(time.Time).IsZero() }, 20*time.Second, 5*time.Millisecond)
	require.True(t, prop(t, alice, a, "LastPushExecutionTime").(time.Time).IsZero())
	require.Empty(t, ring.TokenIDs())
	require.NoError(t, target.RoleSet().AddApplication(role, testpki.ClientAppURI))
	require.NoError(t, target.RoleSet().SetApplicationsExclude(role, false))
	require.NoError(t, target.RoleSet().AddIdentity(role, &ua.IdentityMappingRuleType{
		CriteriaType: ua.IdentityCriteriaTypeAnonymous,
	}))
	require.Eventually(t, func() bool { return len(ring.TokenIDs()) == 3 }, 20*time.Second, 5*time.Millisecond)
	want, err := s.ks.GetSecurityKeys("sg1", 0, 2)
	require.NoError(t, err)
	got, err := ring.CurrentKeys()
	require.NoError(t, err)
	split, err := policy.SplitKey(1, want.Keys[0])
	require.NoError(t, err)
	require.Equal(t, split, got)
	require.Eventually(t, func() bool { return !prop(t, alice, a, "LastPushExecutionTime").(time.Time).IsZero() }, 10*time.Second, 5*time.Millisecond)
}
