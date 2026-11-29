// SPDX-License-Identifier: MIT

package fxserver_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
	"github.com/otfabric/go-opcua/uafx/fxcm"
	"github.com/otfabric/go-opcua/uafx/fxcmid"
	"github.com/otfabric/go-opcua/uafx/fxserver"
)

// sksConf is the SKS configuration of a set, with properties that may be
// secrets.
func sksConf() *uafx.SecurityKeyServerAddressConf {
	props := func() []*ua.KeyValuePair {
		return []*ua.KeyValuePair{
			{Key: &ua.QualifiedName{Name: "password"}, Value: ua.MustVariant("hunter2")},
			{Key: &ua.QualifiedName{NamespaceIndex: 1, Name: "Vendor"}, Value: ua.MustVariant("token")},
		}
	}
	return &uafx.SecurityKeyServerAddressConf{
		Address: "opc.tcp://sks:4840", AddressSelection: []string{"opc.tcp://sks:4840", "opc.tcp://sks2:4840"},
		SecurityPolicyURI:          ua.SecurityPolicyURIBasic256Sha256,
		SecurityPolicyURISelection: []string{"", ua.SecurityPolicyURIBasic256Sha256},
		SecurityPolicyURIModify:    ptrOf(true),
		ServerURI:                  "urn:sks", ServerURIModify: ptrOf(true),
		UsePushModel: true,
		SecurityGroups: []*ua.SecurityGroupDataType{{Name: "G1", SecurityGroupID: "G1", KeyLifetime: 60000,
			SecurityPolicyURI: security.PolicyURIAes256CTR, MaxFutureKeyCount: 5, GroupProperties: props()}},
		PubSubKeyPushTargets: []*ua.PubSubKeyPushTargetDataType{{ApplicationURI: "urn:PLC1", EndpointURL: "opc.tcp://127.0.0.1:1",
			SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256, RequestedKeyCount: 3, RetryInterval: 1000,
			SecurityGroups: []string{"G1"}, PushTargetProperties: props()}},
	}
}

// addSet adds a set to the Manager and waits for its nodes.
func (f *cmFX) addSet(t *testing.T, c *uafx.ConnectionConfigurationSetConf) {
	t.Helper()
	_, err := f.m.Add(c)
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		n, ok := f.cm.SetNode(fxcm.SetKey{Folder: c.ConnectionConfigurationSetFolder, Name: c.BrowseName})
		f.set = n
		return ok
	}, 10*time.Second, 5*time.Millisecond)
}

// structureOf decodes the value of a Variable of the set in the server: a
// client without the UAFX types keeps the body only.
func (f *cmFX) structureOf(t *testing.T, suffix string) uafx.Structure {
	t.Helper()
	eo, ok := f.srv.Node(f.node(suffix)).Value().Value.Value().(*ua.ExtensionObject)
	require.True(t, ok)
	s, err := uafx.DecodeStructure(eo, uafx.NamespaceIndexes{Data: f.ns.Data, AC: f.ns.AC, CM: f.ns.CM})
	require.NoError(t, err)
	return s
}

func (f *cmFX) attr(t *testing.T, suffix string, a ua.AttributeID) any {
	t.Helper()
	res, err := f.c.Read(t.Context(), &ua.ReadRequest{NodesToRead: []*ua.ReadValueID{{NodeID: f.node(suffix), AttributeID: a}}})
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, res.Results[0].Status, suffix)
	return res.Results[0].Value.Value()
}

// TestConnectionManagerSecurityKeyServer: the SKS configuration of a set
// (§6.8.2 Table 89, §9.3.2 Table 122): the SecurityKeyServer with its
// SelectionLists, whose selected values its value has, SecurityGroups and
// PubSubKeyPushTargets without the values of their properties.
func TestConnectionManagerSecurityKeyServer(t *testing.T) {
	t.Parallel()
	f := newCMFX(t, fxserver.ConnectionManagerOptions{Editable: true})

	// A set without SKS configuration has none of the Variables.
	for _, n := range []string{".SecurityKeyServer", ".SecurityGroups", ".PubSubKeyPushTargets"} {
		assert.Equal(t, ua.StatusBadNodeIDUnknown, f.read(t, f.c, f.node(n)).Status, n)
	}

	c := cmConf("Secured")
	c.SecurityKeyServer = sksConf()
	f.addSet(t, c)

	const sks = ".SecurityKeyServer"
	refs := map[string]*ua.ReferenceDescription{}
	for _, r := range browse(t, f.c, f.set, id.HasComponent) {
		refs[r.BrowseName.Name] = r
	}
	require.Contains(t, refs, "SecurityKeyServer")
	assert.Equal(t, f.ns.CM, refs["SecurityKeyServer"].BrowseName.NamespaceIndex)
	assert.Equal(t, uint32(fxcmid.SecurityKeyServerAddressType), refs["SecurityKeyServer"].TypeDefinition.NodeID.IntID())
	assert.Contains(t, refs, "SecurityGroups")
	assert.Contains(t, refs, "PubSubKeyPushTargets")
	for suffix, dt := range map[string]*ua.NodeID{
		sks:                        ua.NewNumericNodeID(f.ns.CM, fxcmid.SecurityKeyServerAddressDataType),
		sks + ".Address":           ua.NewNumericNodeID(0, id.URIString),
		sks + ".SecurityPolicyUri": ua.NewNumericNodeID(0, id.String),
		sks + ".ServerUri":         ua.NewNumericNodeID(0, id.URIString),
		sks + ".UsePushModel":      ua.NewNumericNodeID(0, id.Boolean),
		".SecurityGroups":          ua.NewNumericNodeID(0, id.SecurityGroupDataType),
		".PubSubKeyPushTargets":    ua.NewNumericNodeID(0, id.PubSubKeyPushTargetDataType),
	} {
		assert.Equal(t, dt.String(), f.attr(t, suffix, ua.AttributeIDDataType).(*ua.NodeID).String(), suffix)
	}
	assert.Equal(t, int32(1), f.attr(t, ".SecurityGroups", ua.AttributeIDValueRank))

	assert.Equal(t, &uafx.SecurityKeyServerAddress{Address: "opc.tcp://sks:4840", SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256,
		ServerURI: "urn:sks", UsePushModel: true}, f.structureOf(t, sks))
	assert.Equal(t, "opc.tcp://sks:4840", f.value(t, sks+".Address"))
	assert.Equal(t, []string{"opc.tcp://sks:4840", "opc.tcp://sks2:4840"}, f.value(t, sks+".Address.Selections"))
	assert.Equal(t, true, f.value(t, sks+".Address.RestrictToList"))
	assert.Equal(t, []string{"", ua.SecurityPolicyURIBasic256Sha256}, f.value(t, sks+".SecurityPolicyUri.Selections"))
	assert.Equal(t, true, f.value(t, sks+".SecurityPolicyUri.RestrictToList"), "§9.3.2, also with SecurityPolicyUriModify TRUE")
	assert.Equal(t, false, f.value(t, sks+".ServerUri.RestrictToList"))
	assert.Equal(t, true, f.value(t, sks+".UsePushModel"))

	// No value of a property is readable.
	gs := f.value(t, ".SecurityGroups").([]*ua.ExtensionObject)
	require.Len(t, gs, 1)
	g := gs[0].Value.(*ua.SecurityGroupDataType)
	assert.Equal(t, "G1", g.SecurityGroupID)
	assert.Equal(t, uint32(5), g.MaxFutureKeyCount)
	ts := f.value(t, ".PubSubKeyPushTargets").([]*ua.ExtensionObject)
	require.Len(t, ts, 1)
	p := ts[0].Value.(*ua.PubSubKeyPushTargetDataType)
	assert.Equal(t, "urn:PLC1", p.ApplicationURI)
	assert.Equal(t, []string{"G1"}, p.SecurityGroups)
	for _, props := range [][]*ua.KeyValuePair{g.GroupProperties, p.PushTargetProperties} {
		require.Len(t, props, 2)
		for _, kv := range props {
			assert.NotEmpty(t, kv.Key.Name)
			assert.Nil(t, kv.Value.Value())
		}
	}

	// The access of the other set data (§5.9 Table 2, §6.8.1).
	assert.Equal(t, ua.StatusBadLocked, f.write(t, f.c, f.node(sks+".Address"), "opc.tcp://sks2:4840"))
	_, _ = f.edit(t, f.c, uafx.StartEditing, f.set)
	plain := f.client(t, "urn:test:plain", false)
	assert.Equal(t, ua.StatusBadUserAccessDenied, f.write(t, plain, f.node(sks+".Address"), "opc.tcp://sks2:4840"))
	for _, n := range []string{sks, sks + ".UsePushModel", ".SecurityGroups", ".PubSubKeyPushTargets"} {
		v := f.read(t, f.c, f.node(n)).Value.Value()
		assert.NotEqual(t, ua.StatusOK, f.write(t, f.c, f.node(n), v), n)
		assert.Equal(t, byte(ua.AccessLevelTypeCurrentRead), f.attr(t, n, ua.AttributeIDAccessLevel), n)
	}
	assert.Equal(t, ua.StatusBadOutOfRange, f.write(t, f.c, f.node(sks+".Address"), "opc.tcp://elsewhere:4840"))
	assert.Equal(t, ua.StatusBadOutOfRange, f.write(t, f.c, f.node(sks+".SecurityPolicyUri"), ua.SecurityPolicyURINone))
	require.Equal(t, ua.StatusOK, f.write(t, f.c, f.node(sks+".Address"), "opc.tcp://sks2:4840"))
	require.Equal(t, ua.StatusOK, f.write(t, f.c, f.node(sks+".SecurityPolicyUri"), ""))
	require.Equal(t, ua.StatusOK, f.write(t, f.c, f.node(sks+".ServerUri"), "urn:sks2"))
	assert.Equal(t, &uafx.SecurityKeyServerAddress{Address: "opc.tcp://sks2:4840", ServerURI: "urn:sks2", UsePushModel: true}, f.structureOf(t, sks))
	sc, _ := f.edit(t, f.c, uafx.CommitUpdates, f.set)
	require.Equal(t, ua.StatusGood, sc)
	key := fxcm.SetKey{Folder: []string{"Plant"}, Name: "Secured"}
	cfg, _ := f.m.Config(key)
	got := cfg.Conf().SecurityKeyServer
	assert.Equal(t, "opc.tcp://sks2:4840", got.Address)
	assert.Equal(t, "hunter2", got.SecurityGroups[0].GroupProperties[0].Value.Value(), "the set keeps its values")

	// The Variables follow the configuration of the set.
	c = cfg.Conf()
	c.SecurityKeyServer.SecurityGroups, c.SecurityKeyServer.PubSubKeyPushTargets = nil, nil
	_, err := f.m.Replace(t.Context(), c)
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		return f.read(t, f.c, f.node(".SecurityGroups")).Status == ua.StatusBadNodeIDUnknown
	}, 10*time.Second, 5*time.Millisecond)
	assert.Equal(t, ua.StatusBadNodeIDUnknown, f.read(t, f.c, f.node(".PubSubKeyPushTargets")).Status)
	assert.Equal(t, "opc.tcp://sks2:4840", f.value(t, sks+".Address"))
	c.SecurityKeyServer = &uafx.SecurityKeyServerAddressConf{}
	_, err = f.m.Replace(t.Context(), c)
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		return f.read(t, f.c, f.node(sks)).Status == ua.StatusBadNodeIDUnknown
	}, 10*time.Second, 5*time.Millisecond, "a null SecurityKeyServer")
}

// TestConnectionManagerServerAddress: the value of a ServerAddress has the
// values selected in its components; SecurityMode and SecurityPolicyUri have
// RestrictToList TRUE (§9.2.2 Table 121).
func TestConnectionManagerServerAddress(t *testing.T) {
	t.Parallel()
	f := newCMFX(t, fxserver.ConnectionManagerOptions{Editable: true}, server.WithAuditing(true))
	c := cmConf("Free")
	sa := c.ServerAddresses[0]
	sa.AddressModify, sa.SecurityModeModify, sa.SecurityPolicyURIModify = ptrOf(true), ptrOf(true), ptrOf(true)
	f.addSet(t, c)
	const n = ".ServerAddress[PLC1]"
	assert.Equal(t, &uafx.ServerAddress{Address: "opc.tcp://127.0.0.1:1", SecurityMode: ua.MessageSecurityModeNone, ServerURI: "urn:PLC1"}, f.structureOf(t, n))
	assert.Equal(t, uint32(id.URIString), f.attr(t, n+".Address", ua.AttributeIDDataType).(*ua.NodeID).IntID())
	assert.Equal(t, uint32(id.URIString), f.attr(t, n+".ServerUri", ua.AttributeIDDataType).(*ua.NodeID).IntID())
	assert.Equal(t, false, f.value(t, n+".Address.RestrictToList"))
	assert.Equal(t, true, f.value(t, n+".SecurityMode.RestrictToList"))
	assert.Equal(t, true, f.value(t, n+".SecurityPolicyUri.RestrictToList"))
	assert.Equal(t, []string{""}, f.value(t, n+".SecurityPolicyUri.Selections"))
	_, _ = f.edit(t, f.c, uafx.StartEditing, f.set)
	assert.Equal(t, ua.StatusBadOutOfRange, f.write(t, f.c, f.node(n+".SecurityMode"), int32(ua.MessageSecurityModeSignAndEncrypt)))
	assert.Equal(t, ua.StatusBadOutOfRange, f.write(t, f.c, f.node(n+".SecurityPolicyUri"), ua.SecurityPolicyURIBasic256Sha256))
	require.Equal(t, ua.StatusOK, f.write(t, f.c, f.node(n+".Address"), "opc.tcp://plc:4840"))
	require.Equal(t, ua.StatusOK, f.write(t, f.c, f.node(n+".SecurityMode"), int32(ua.MessageSecurityModeSign)))
	assert.Equal(t, &uafx.ServerAddress{Address: "opc.tcp://plc:4840", SecurityMode: ua.MessageSecurityModeSign, ServerURI: "urn:PLC1"}, f.structureOf(t, n))
}

// TestConnectionManagerSecurityKeyServer_Nodes: a set whose SKS Variables
// cannot be added is not exposed, and leaves none of its nodes behind; the
// Variables have defaults for a configuration without SKS.
func TestConnectionManagerSecurityKeyServer_Nodes(t *testing.T) {
	t.Parallel()
	f := newCMFX(t, fxserver.ConnectionManagerOptions{Editable: true})
	c := cmConf("Taken")
	c.SecurityKeyServer = sksConf()
	require.NoError(t, fxserver.BuildSet(f.cm, "Taken", c, cmConf("Taken")))

	const set = "cm.set:Taken"
	ns, err := f.srv.Namespace(int(f.ns.CM))
	require.NoError(t, err)
	for _, suffix := range []string{".SecurityKeyServer", ".SecurityKeyServer.Address", ".SecurityKeyServer.UsePushModel",
		".SecurityGroups", ".PubSubKeyPushTargets"} {
		n := server.NewVariableNode(ua.NewStringNodeID(f.ns.CM, set+suffix), "taken", int32(1))
		ns.AddNode(n)
		require.ErrorIs(t, fxserver.BuildSet(f.cm, "Taken", c, c), fxserver.ErrConnectionManager, suffix)
		require.Nil(t, f.srv.Node(ua.NewStringNodeID(f.ns.CM, set)), suffix)
		require.Nil(t, f.srv.Node(ua.NewStringNodeID(f.ns.CM, set+".Version")), suffix)
		require.Equal(t, ua.StatusOK, ns.DeleteNode(n.ID()))
	}
	require.NoError(t, fxserver.BuildSet(f.cm, "Taken", c, c))
}
