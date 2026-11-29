// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	pubsubsec "github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/ua"
)

func newPushModel(t *testing.T) (*SecurityKeyService, *pubsubsec.KeyPusher) {
	t.Helper()
	ks := pubsubsec.NewKeyService()
	p, err := pubsubsec.NewKeyPusher(ks, pubsubsec.KeyPusherConfig{
		Dial: func(context.Context, pubsubsec.PushTarget) (pubsubsec.PushSession, error) {
			return nil, errors.New("no network")
		},
	})
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = p.Close() })
	srv, err := New(EndPoint("localhost", 0))
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = srv.Close() })
	h, err := srv.EnableSecurityKeyService(ks, SKSKeyPusher(p))
	require.NoError(t, err)
	return h, p
}

func pushCaller(mode ua.MessageSecurityMode) context.Context {
	return context.WithValue(context.Background(), methodCallerKey{}, &MethodCaller{
		SessionID: ua.NewNumericNodeID(1, 1), SecurityMode: mode, Identity: &ua.UserNameIdentityToken{UserName: "admin"},
	})
}

// TestSKSPushHandlers: called without the checks of the Call service, the
// handlers of the push model check the channel, the arguments and the
// Object themselves (OPC 10000-14 §8.6, §8.7).
func TestSKSPushHandlers(t *testing.T) {
	h, _ := newPushModel(t)
	none := ua.NewStringNodeID(9, "none")
	policy := ua.MustVariant(ua.NewExtensionObject(&ua.UserTokenPolicy{}))
	for name, c := range map[string]struct {
		f       MethodHandler
		args    []*ua.Variant
		unknown ua.StatusCode // for an Object that is none of the kind
	}{
		"AddPushTarget": {h.addPushTarget, []*ua.Variant{ua.MustVariant("urn:a"), ua.MustVariant("opc.tcp://h"), ua.MustVariant("p"), policy,
			ua.MustVariant(uint16(3)), ua.MustVariant(float64(1000))}, ua.StatusBadNodeIDUnknown},
		"RemovePushTarget":         {h.removePushTarget, []*ua.Variant{ua.MustVariant(none)}, ua.StatusBadNodeIDUnknown},
		"AddPushTargetFolder":      {h.addPushTargetFolder, []*ua.Variant{ua.MustVariant("f")}, ua.StatusBadNodeIDUnknown},
		"RemovePushTargetFolder":   {h.removePushTargetFolder, []*ua.Variant{ua.MustVariant(none)}, ua.StatusBadNodeIDUnknown},
		"ConnectSecurityGroups":    {h.connectSecurityGroups, []*ua.Variant{ua.MustVariant([]*ua.NodeID{none})}, ua.StatusBadNodeIDUnknown},
		"DisconnectSecurityGroups": {h.disconnectSecurityGroups, []*ua.Variant{ua.MustVariant([]*ua.NodeID{none})}, ua.StatusBadNodeIDUnknown},
		"TriggerKeyUpdate":         {h.triggerKeyUpdate, nil, ua.StatusBadNodeIDUnknown},
	} {
		t.Run(name, func(t *testing.T) {
			signed := pushCaller(ua.MessageSecurityModeSign)
			_, st := c.f(context.Background(), none, nil, c.args)
			require.Equal(t, ua.StatusBadSecurityModeInsufficient, st)
			_, st = c.f(pushCaller(ua.MessageSecurityModeNone), none, nil, c.args)
			require.Equal(t, ua.StatusBadSecurityModeInsufficient, st)
			_, st = c.f(signed, none, nil, c.args)
			require.Equal(t, c.unknown, st)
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
	_, ok := h.groupOf(nil)
	require.False(t, ok)
	require.Equal(t, ua.StatusBadNodeIDUnknown, h.notOfType(nil))
	require.Equal(t, ua.StatusBadNodeIDUnknown, pushStatus(ua.StatusBadNotFound), "a target removed meanwhile")
}

// TestSKSPushSync: the nodes become those of the KeyPusher whatever changed
// between two looks at it.
func TestSKSPushSync(t *testing.T) {
	h, p := newPushModel(t)
	tgt := pubsubsec.PushTarget{
		ApplicationURI: "urn:a", EndpointURL: "opc.tcp://h", SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256,
		RequestedKeyCount: 3, RetryInterval: time.Hour,
	}
	require.NoError(t, p.AddPushTarget(tgt))
	old := h.push.targets["urn:a"].node
	old.mu.Lock()
	old.refs = append(old.refs, nil) // ignored
	old.mu.Unlock()

	// Removed and added again with other arguments, unseen.
	h.push.cancel()
	require.NoError(t, p.RemovePushTarget("urn:a"))
	tgt.RequestedKeyCount = 4
	tgt.Folder = []string{"f"}
	require.NoError(t, p.AddPushTarget(tgt))
	h.pushChanged("urn:a")
	now := h.push.targets["urn:a"]
	require.NotSame(t, old, now.node)
	require.Same(t, now.node, h.srv.Node(now.node.ID()))
	require.Equal(t, uint16(4), now.cfg.RequestedKeyCount)
	require.False(t, hasForwardRef(h.push.root, now.node.ID(), id.HasComponent))
	require.True(t, hasForwardRef(h.pushFolderLocked([]string{"f"}), now.node.ID(), id.HasComponent))

	// A SecurityGroup that was connected before it had a node.
	h.cancel()
	require.NoError(t, h.ks.AddSecurityGroup(pubsubsec.SecurityGroupConfig{SecurityGroupID: "sg", SecurityPolicyURI: pubsubsec.PolicyURIAes256CTR, KeyLifetime: time.Hour}))
	_, err := p.ConnectSecurityGroup("urn:a", "sg")
	require.NoError(t, err)
	h.pushChanged("urn:a")
	require.Empty(t, now.groups)
	cfg, _ := h.ks.SecurityGroup("sg")
	h.addGroupNode(cfg)
	require.True(t, hasForwardRef(now.node, h.groups["sg"].ID(), id.HasPushedSecurityGroup))

	// The SecurityGroup is removed and added again, unseen by the push target.
	first := h.groups["sg"]
	h.removeGroupNode("sg")
	h.addGroupNode(cfg)
	require.NotSame(t, first, h.groups["sg"])
	pushed := 0
	for _, r := range now.node.refsSnapshot() {
		if r.IsForward && r.ReferenceTypeID.IntID() == id.HasPushedSecurityGroup {
			pushed++
		}
	}
	require.Equal(t, 1, pushed)
}

// TestSKSPushRestrictions: the Methods of the push model need a signed
// channel and have the RolePermissions of AddPushTarget, those of
// SecurityKeyServerAdmin (OPC 10000-14 §8.8), on every Object; a server
// without the option is as it was.
func TestSKSPushRestrictions(t *testing.T) {
	h, _ := newPushModel(t)
	plain, err := New(EndPoint("localhost", 0))
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = plain.Close() })
	for _, m := range pushMethods {
		n := h.srv.Node(ua.NewNumericNodeID(0, m))
		require.Equal(t, uint16(ua.AccessRestrictionTypeSigningRequired), n.getAttr(ua.AttributeIDAccessRestrictions).Value.Value(), m)
		require.Len(t, n.rolePermissions, 1, m)
		require.Equal(t, ua.RoleSecurityKeyServerAdmin.NodeID().String(), n.rolePermissions[0].RoleID.String(), m)
	}
	n := plain.Node(ua.NewNumericNodeID(0, id.PubSubKeyPushTargetTypeTriggerKeyUpdate))
	require.Empty(t, n.rolePermissions)
}
