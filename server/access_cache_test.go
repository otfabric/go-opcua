// SPDX-License-Identifier: MIT

package server

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/channelsec"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

func grant(role ua.WellKnownRole, p ua.PermissionType) *ua.RolePermissionType {
	return &ua.RolePermissionType{RoleID: role.NodeID(), Permissions: p}
}

func channelWith(mode ua.MessageSecurityMode) *uasc.SecureChannel {
	policy := ua.SecurityPolicyURIBasic256Sha256
	if mode == ua.MessageSecurityModeNone {
		policy = ua.SecurityPolicyURINone
	}
	return uasc.NewCryptoChannel(&uasc.Config{SecurityPolicyURI: policy, SecurityMode: mode})
}

// keptFixture is a server whose library decides alone about the access of a
// session, an Operator with the identity of a user on an encrypted channel, to
// the Variable node, which the Operator may read.
type keptFixture struct {
	*samplerFixture
	node *ua.NodeID
	n    *Node
	sess *session
	item *MonitoredItem
}

func newKeptFixture(t *testing.T) *keptFixture {
	f := &keptFixture{samplerFixture: newSamplerFixture(t)}
	f.node = f.samplerFixture.node("rw_int32")
	f.n = f.srv.Node(f.node)
	require.NoError(t, f.n.SetAttribute(ua.AttributeIDRolePermissions, DataValueFromValue([]*ua.ExtensionObject{
		ua.NewExtensionObject(grant(ua.RoleOperator, ua.PermissionTypeBrowse|ua.PermissionTypeRead)),
	})))
	f.sess = f.session()
	f.sub.Session = f.sess
	f.item = f.add(1, f.node, nil)
	waitAnnounced(t, f.srv)
	return f
}

// session returns an activated session of an Operator on an encrypted channel.
func (f *keptFixture) session() *session {
	sess := f.srv.sb.NewSession()
	sess.activated.Store(true)
	sess.channel.Store(channelWith(ua.MessageSecurityModeSignAndEncrypt))
	sess.setRoles([]*ua.NodeID{ua.RoleOperator.NodeID()})
	return sess
}

func (f *keptFixture) holds() bool {
	sess, sc := f.sub.access()
	return f.srv.keptAccessOf(f.item, sess, sc) != nil
}

// TestKeptAccess_Dependencies: a decision that was kept does not outlast any of
// the things it depends on. Each case changes one of them after the decision
// was made and used: what was queued before is not published, and the next
// sample is the status (Part 4 §5.13.2.1; §5.7.3.1 for the user).
func TestKeptAccess_Dependencies(t *testing.T) {
	denied, insecure := ua.StatusBadUserAccessDenied, ua.StatusBadSecurityModeInsufficient
	set := func(f *keptFixture, attr ua.AttributeID, v any) {
		require.NoError(f.t, f.n.SetAttribute(attr, DataValueFromValue(v)))
	}
	defaults := func(f *keptFixture, d NamespaceDefaults) {
		require.NoError(f.t, f.srv.SetNamespaceDefaults(f.ns.Name(), d))
	}
	for name, c := range map[string]struct {
		// before prepares the fixture, change takes the right to read away.
		before, change func(f *keptFixture)
		want           ua.StatusCode
	}{
		"Roles of the session": {want: denied, change: func(f *keptFixture) {
			f.sess.setRoles([]*ua.NodeID{ua.RoleAnonymous.NodeID()})
		}},
		"expired identity": {want: denied, change: func(f *keptFixture) {
			f.sess.rolesMu.Lock()
			f.sess.identityExpires = time.Now().Add(-time.Minute)
			f.sess.rolesMu.Unlock()
			require.True(f.t, f.srv.makeAnonymous(f.sess, time.Now()))
		}},
		"another session": {want: denied, change: func(f *keptFixture) {
			// On the same channel, and with as many changes: only the
			// session is another.
			sess := f.srv.sb.NewSession()
			sess.activated.Store(true)
			sess.channel.Store(f.sess.channel.Load())
			sess.setRoles([]*ua.NodeID{ua.RoleAnonymous.NodeID()})
			require.Equal(f.t, f.sess.rolesGen.Load(), sess.rolesGen.Load())
			require.Equal(f.t, f.sess.lifeGen.Load(), sess.lifeGen.Load())
			f.sub.Mu.Lock()
			f.sub.Session = sess
			f.sub.Mu.Unlock()
		}},
		"no session": {want: denied, change: func(f *keptFixture) {
			f.sub.Mu.Lock()
			f.sub.Session = nil
			f.sub.Mu.Unlock()
		}},
		"channel of the session": {
			want: insecure,
			before: func(f *keptFixture) {
				set(f, ua.AttributeIDAccessRestrictions, uint16(ua.AccessRestrictionTypeSigningRequired))
			},
			change: func(f *keptFixture) { f.sess.channel.Store(channelWith(ua.MessageSecurityModeNone)) },
		},
		"security of the channel": {
			want: insecure,
			before: func(f *keptFixture) {
				sc := channelWith(ua.MessageSecurityModeSign)
				f.srv.overTLS.Store(sc, channelsec.Security{Mode: ua.MessageSecurityModeSign, TransportConfidentiality: true,
					TransportIntegrity: true, ApplicationAuthenticationRequired: true, EncryptionEnabled: true})
				f.sess.channel.Store(sc)
				set(f, ua.AttributeIDAccessRestrictions, uint16(ua.AccessRestrictionTypeEncryptionRequired))
			},
			change: func(f *keptFixture) { f.srv.overTLS.Delete(f.sess.channel.Load()) },
		},
		"activation of the session": {
			want: insecure,
			before: func(f *keptFixture) {
				sc := channelWith(ua.MessageSecurityModeSign)
				f.srv.overTLS.Store(sc, channelsec.Security{Mode: ua.MessageSecurityModeSign, TransportConfidentiality: true,
					TransportIntegrity: true, ApplicationAuthenticationRequired: true, EncryptionEnabled: true})
				f.sess.channel.Store(sc)
				set(f, ua.AttributeIDAccessRestrictions, uint16(ua.AccessRestrictionTypeEncryptionRequired))
			},
			change: func(f *keptFixture) { f.sess.activated.Store(false) },
		},
		"RolePermissions": {want: denied, change: func(f *keptFixture) {
			set(f, ua.AttributeIDRolePermissions, []*ua.ExtensionObject{ua.NewExtensionObject(grant(ua.RoleSupervisor, ua.PermissionTypeRead))})
		}},
		"AccessRestrictions": {
			want:   insecure,
			before: func(f *keptFixture) { f.sess.channel.Store(channelWith(ua.MessageSecurityModeSign)) },
			change: func(f *keptFixture) {
				set(f, ua.AttributeIDAccessRestrictions, uint16(ua.AccessRestrictionTypeEncryptionRequired))
			},
		},
		"AccessLevel": {want: ua.StatusBadNotReadable, change: func(f *keptFixture) {
			set(f, ua.AttributeIDAccessLevel, byte(ua.AccessLevelTypeCurrentWrite))
		}},
		"UserAccessLevel": {want: denied, change: func(f *keptFixture) {
			set(f, ua.AttributeIDUserAccessLevel, byte(ua.AccessLevelTypeCurrentWrite))
		}},
		"attribute stored by the server": {want: ua.StatusBadNotReadable, change: func(f *keptFixture) {
			f.n.mu.Lock()
			f.n.setAttr(ua.AttributeIDAccessLevel, DataValueFromValue(byte(ua.AccessLevelTypeNone)))
			f.n.mu.Unlock()
		}},
		"DefaultRolePermissions": {
			want:   denied,
			before: func(f *keptFixture) { set(f, ua.AttributeIDRolePermissions, []*ua.ExtensionObject{}) },
			change: func(f *keptFixture) {
				defaults(f, NamespaceDefaults{RolePermissions: []*ua.RolePermissionType{grant(ua.RoleSupervisor, ua.PermissionTypeRead)}})
			},
		},
		"DefaultAccessRestrictions": {
			want:   insecure,
			before: func(f *keptFixture) { f.sess.channel.Store(channelWith(ua.MessageSecurityModeSign)) },
			change: func(f *keptFixture) {
				defaults(f, NamespaceDefaults{HasAccessRestrictions: true, AccessRestrictions: ua.AccessRestrictionTypeEncryptionRequired})
			},
		},
		"a Role that is removed": {want: denied, change: func(f *keptFixture) {
			f.srv.deleteRolePermissions(ua.RoleOperator.NodeID())
		}},
		"another Node with the NodeId": {want: denied, change: func(f *keptFixture) {
			n := NewVariableNode(f.node, "rw_int32", int32(9))
			n.rolePermissions = []*ua.RolePermissionType{grant(ua.RoleSupervisor, ua.PermissionTypeRead)}
			f.ns.AddNode(n)
		}},
		"a Guard": {want: denied, change: func(f *keptFixture) {
			// The library does not decide alone any more: what it decided
			// before is not used, whatever else changes.
			f.srv.AddGuard(allowGuard{})
			require.False(f.t, f.holds())
			f.sess.setRoles([]*ua.NodeID{ua.RoleAnonymous.NodeID()})
		}},
		"an AccessController": {want: denied, change: func(f *keptFixture) {
			ac := &accessSwitch{}
			ac.set(denied)
			f.srv.cfg.accessController = ac
		}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newKeptFixture(t)
			if c.before != nil {
				c.before(f)
			}
			f.svc.ChangeNotification(f.node)
			waitAnnounced(t, f.srv)
			f.settled()
			f.drain()
			f.set(f.node, int32(1))
			require.Equal(t, []any{int32(1)}, f.drain())
			require.True(t, f.holds(), "the decision is kept")
			f.set(f.node, int32(2))
			require.Len(t, f.queued(f.item), 1)
			require.True(t, f.holds())

			old := f.item.kept.Load()
			c.change(f)
			// The items may have been evaluated again already.
			if f.holds() {
				require.NotSame(t, old, f.item.kept.Load())
				require.Equal(t, c.want, f.item.kept.Load().st)
			}
			require.Equal(t, c.want, f.svc.itemAccess(f.item, accessOnPublish))
			waitAnnounced(t, f.srv)
			f.settled()
			require.Equal(t, []any{c.want}, f.drain(), "what was queued is not published")
			require.NoError(t, f.srv.Node(f.node).SetAttribute(ua.AttributeIDValue, DataValueFromValue(int32(3))))
			f.srv.ChangeNotification(f.node)
			require.Empty(t, f.drain(), "the status is reported once, and no value")
			require.Equal(t, c.want, f.item.denied)
		})
	}
}

// settled waits until no sample of the fixture is due or being taken.
func (f *keptFixture) settled() {
	f.t.Helper()
	require.Eventually(f.t, func() bool {
		f.svc.Mu.Lock()
		defer f.svc.Mu.Unlock()
		return f.svc.due.len() == 0 && f.item.reading == 0 && !f.svc.sampling
	}, 10*time.Second, time.Millisecond)
}

// allowGuard is a Guard that allows everything.
type allowGuard struct{ Guard }

// TestKeptAccess_Granted: a decision that denied does not outlast a change that
// gives the right to read either.
func TestKeptAccess_Granted(t *testing.T) {
	f := newKeptFixture(t)
	f.sess.setRoles([]*ua.NodeID{ua.RoleAnonymous.NodeID()})
	f.set(f.node, int32(1))
	require.Equal(t, []any{ua.StatusBadUserAccessDenied}, f.drain())
	require.True(t, f.holds())
	f.sess.setRoles([]*ua.NodeID{ua.RoleOperator.NodeID()})
	f.set(f.node, int32(2))
	require.Equal(t, []any{int32(2)}, f.drain())

	// The user of the session changed, whatever it means for the Roles.
	require.True(t, f.holds())
	f.sess.lifeGen.Add(1)
	require.False(t, f.holds())
}

// TestKeptAccess_Deleted: the Node of a decision is looked up again when any
// Node was added or deleted; one that is gone has no decision.
func TestKeptAccess_Deleted(t *testing.T) {
	f := newKeptFixture(t)
	f.set(f.node, int32(1))
	require.True(t, f.holds())
	kept := f.item.kept.Load()

	f.ns.AddNewVariableStringNode("other", int32(1))
	require.NotEqual(t, nodeIncarnations.Load(), kept.space.Load())
	require.Eventually(t, func() bool { // other tests add Nodes as well
		return f.holds() && kept.space.Load() == nodeIncarnations.Load()
	}, 10*time.Second, time.Millisecond)
	require.Same(t, kept, f.item.kept.Load())
	f.drain()

	require.Equal(t, ua.StatusOK, f.ns.DeleteNode(f.node))
	require.False(t, f.holds())
	f.svc.ChangeNotification(f.node)
	require.Equal(t, []any{ua.StatusBadNodeIDUnknown}, f.drain())
	sess, sc := f.sub.access()
	require.Nil(t, f.srv.beginKept(f.item, sess, sc))

	// The same Node again is another incarnation of the NodeId.
	f.ns.AddNode(f.n)
	require.False(t, f.holds())
}

// TestKeptAccess_NotKept: where more than accessFacts decides, or the
// application does, no decision is kept.
func TestKeptAccess_NotKept(t *testing.T) {
	f := newKeptFixture(t)
	read := func(nid *ua.NodeID, attr ua.AttributeID) *ua.ReadValueID {
		return &ua.ReadValueID{NodeID: nid, AttributeID: attr}
	}
	value := ua.AttributeIDValue
	require.True(t, f.srv.keepsAccess(read(f.node, value)))
	require.True(t, f.srv.keepsAccess(read(f.node, ua.AttributeIDBrowseName)))
	require.False(t, f.srv.keepsAccess(nil))
	require.False(t, f.srv.keepsAccess(read(nil, value)))
	require.False(t, f.srv.keepsAccess(read(f.node, ua.AttributeIDEventNotifier)))
	require.False(t, f.srv.keepsAccess(read(ua.NewNumericNodeID(0, id.ServerServerStatusCurrentTime), value)))

	diag := f.srv.diag
	require.NotNil(t, diag)
	old := diag.nsIndex.Load()
	diag.nsIndex.Store(int32(f.ns.ID()))
	require.False(t, f.srv.keepsAccess(read(f.node, value)), "the diagnostics of the sessions")
	diag.nsIndex.Store(old)
	f.srv.diag = nil
	require.True(t, f.srv.keepsAccess(read(f.node, value)))
	f.srv.diag = diag

	foreign := f.add(2, ua.NewStringNodeID(uint16(f.srv.AddNamespace(newTestSpace())), "x"), nil)
	sess, sc := f.sub.access()
	require.Nil(t, f.srv.beginKept(foreign, sess, sc), "a NameSpace of the application")
	require.NotNil(t, f.srv.beginKept(f.item, sess, sc))
	f.srv.AddGuard(allowGuard{})
	require.Nil(t, f.srv.beginKept(f.item, sess, sc))
}

// TestSetAttr_AccessGeneration: storing an attribute that decides about the
// access starts a new generation, storing another does not.
func TestSetAttr_AccessGeneration(t *testing.T) {
	n := NewVariableNode(ua.NewStringNodeID(1, "x"), "x", int32(1))
	gen := n.permGen.Load()
	n.setAttr(ua.AttributeIDDescription, DataValueFromValue(ua.NewLocalizedText("x")))
	require.Equal(t, gen, n.permGen.Load())
	for _, a := range []ua.AttributeID{ua.AttributeIDAccessLevel, ua.AttributeIDUserAccessLevel, ua.AttributeIDAccessRestrictions} {
		n.setAttr(a, DataValueFromValue(byte(1)))
		require.Greater(t, n.permGen.Load(), gen)
		gen = n.permGen.Load()
	}
}
