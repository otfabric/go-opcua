// SPDX-License-Identifier: MIT

package fxserver_test

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/fxtest"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
	"github.com/otfabric/go-opcua/uafx/fxcm"
	"github.com/otfabric/go-opcua/uafx/fxserver"
	"github.com/otfabric/go-opcua/uafx/fxstore"
)

// TestEstablishEnableAccess: EnableCommunicationCmd has no more rights than its
// caller: what the caller may not enable with the Enable Methods stays disabled.
func TestEstablishEnableAccess(t *testing.T) {
	t.Parallel()
	var deny, plain atomic.Bool
	admin := &fxtest.ConnectionAdmin{}
	f := newFXAdmin(t, admin, fxtest.PrepareConnections, fxserver.ConnectionOptions{Store: &fxstore.MemoryStore{}},
		server.WithPubSubAuthorizer(func(_ context.Context, _ *server.MethodCaller, method string) ua.StatusCode {
			if deny.Load() && method == "Enable" {
				return ua.StatusBadUserAccessDenied
			}
			return ua.StatusOK
		}),
		server.WithRoleMapper(func(tok ua.IdentityToken) []*ua.NodeID {
			roles := admin.Roles(server.DefaultRoleMapper(tok))
			if !plain.Load() {
				roles = append(roles, fxserver.ConfigureAdmin())
			}
			return roles
		}))
	ep := f.operational(t, "ToPeer", -1)
	rt := f.srv.PubSub()
	w := f.lookup(t, pubsub.KindDataSetWriter, pubConn, wgName, writerName)
	enable := &uafx.EstablishConnectionsRequest{CommandMask: uafx.EnableCommunicationCmd,
		ConnectionEndpointConfigurations: []*uafx.ConnectionEndpointConfiguration{{FunctionalEntityNode: f.id(motionID),
			ConnectionEndpoint: &uafx.ConnectionEndpointDefinition{Node: ep}}}}
	enabled := func() bool {
		info, err := rt.Component(w)
		require.NoError(t, err)
		return info.Enabled
	}

	// Nothing to enable: nothing to refuse.
	deny.Store(true)
	require.Equal(t, ua.StatusOK, f.establish(t, enable).Status)

	require.NoError(t, rt.Disable(w))
	res := f.establish(t, enable)
	require.Equal(t, ua.StatusUncertain, res.Status)
	require.Equal(t, ua.StatusBadUserAccessDenied, res.ConnectionEndpointConfigurationResults[0].EnableCommunicationResult)
	require.False(t, enabled(), "an authorizer that refuses Enable")

	deny.Store(false)
	plain.Store(true)
	res, err := uafx.EstablishConnections(context.Background(), f.client(t, "urn:test:plain"), f.id(ctlID), enable)
	require.NoError(t, err)
	require.Equal(t, ua.StatusBadUserAccessDenied, res.ConnectionEndpointConfigurationResults[0].EnableCommunicationResult)
	require.False(t, enabled(), "a caller without ConfigureAdmin")

	require.Equal(t, ua.StatusOK, f.establish(t, enable).Status)
	require.True(t, enabled())
}

// writeDenier denies the writes of one node.
type writeDenier struct {
	server.DefaultAccessController
	deny atomic.Pointer[ua.NodeID]
}

func (a *writeDenier) CheckWrite(_ context.Context, _ *server.Session, n *ua.NodeID) ua.StatusCode {
	if d := a.deny.Load(); d != nil && d.Equal(n) {
		return ua.StatusBadUserAccessDenied
	}
	return ua.StatusOK
}

// TestStoredVariablesWriteAccess: a caller stores and clears the Variables that
// it may write.
func TestStoredVariablesWriteAccess(t *testing.T) {
	t.Parallel()
	ac := &writeDenier{}
	f := newFX(t, fxserver.ConnectionOptions{Store: &fxstore.MemoryStore{}}, server.WithAccessController(ac))
	sc, _, err := f.storeVars(t, motionCfgID, gainID, axisGainID)
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, sc)
	before := f.listed(t, motionCfgID)

	ac.deny.Store(f.id(gainID))
	setValue(t, f.srv, f.id(gainID), 9.0)
	sc, res, err := f.storeVars(t, motionCfgID, gainID, axisGainID)
	require.NoError(t, err)
	require.Equal(t, ua.StatusUncertain, sc)
	require.Equal(t, []ua.StatusCode{ua.StatusBadUserAccessDenied, ua.StatusOK}, res)
	require.Equal(t, before, f.listed(t, motionCfgID))
	sc, res, err = f.clearVars(t, motionCfgID, gainID, axisGainID)
	require.NoError(t, err)
	require.Equal(t, ua.StatusUncertain, sc)
	require.Equal(t, []ua.StatusCode{ua.StatusBadUserAccessDenied, ua.StatusOK}, res)
	require.Equal(t, map[string]any{f.key(gainID): before[f.key(gainID)]}, f.listed(t, motionCfgID))
}

// TestConnectionManagerFileProperties: who may not write the file reads it
// without the values of the properties that the Variables leave out. Who may write it
// reads it over an encrypted channel.
func TestConnectionManagerFileProperties(t *testing.T) {
	t.Parallel()
	f := newCMFX(t, fxserver.ConnectionManagerOptions{File: true}, testutil.EncryptedAs(appURI))
	c := cmConf("Secured")
	c.SecurityKeyServer = sksConf()
	props := func() []*ua.KeyValuePair {
		return []*ua.KeyValuePair{{Key: &ua.QualifiedName{Name: "password"}, Value: ua.MustVariant("hunter2")}, {Key: &ua.QualifiedName{Name: "more"}}}
	}
	ac, flow := c.AutomationComponentConfigurations[0], c.CommunicationFlows[0].(*uafx.PubSubCommunicationFlowConfigurationConf)
	c.SecurityKeyServer.SksProperties = props()
	c.ConnectionConfigurationSetProperties = props()
	c.ServerAddresses[0].ServerProperties = props()
	ac.AutomationComponentProperties = props()
	ac.AssetVerification = append(ac.AssetVerification, &uafx.AssetVerificationConf{AssetToVerify: ac.AutomationComponentNode, AssetProperties: props()})
	ac.CommunicationModelConfig = &uafx.PubSubCommunicationModelConfiguration{PubSubConfiguration: &ua.PubSubConfiguration2DataType{
		ConfigurationProperties: props(),
		SecurityGroups:          []*ua.SecurityGroupDataType{{Name: "G2", GroupProperties: props()}},
		PublishedDataSets: []*ua.PublishedDataSetDataType{{Name: "D", DataSetMetaData: &ua.DataSetMetaDataType{
			Fields: []*ua.FieldMetaData{{Name: "F", Properties: props()}}}}},
	}}
	flow.FlowProperties = props()
	flow.SubscriberConfigurations = append(flow.SubscriberConfigurations, &uafx.SubscriberConfigurationConf{BrowseName: "Extra", SubscriberProperties: props()})
	c.Connections[0].ConnectionProperties = props()
	c.Connections[0].Endpoint1.EndpointProperties = props()
	c.Connections[0].Endpoint2.EndpointProperties = props()
	f.addSet(t, c)
	require.Equal(t, ua.StatusBadSecurityModeInsufficient, f.file(t, f.c, "Open", uint8(0x01)).StatusCode)
	var data []byte
	read := func(cl *opcua.Client) *uafx.ConnectionConfigurationSetConf {
		t.Helper()
		call := func(name string, args ...any) []*ua.Variant {
			t.Helper()
			in := make([]*ua.Variant, len(args))
			for i, a := range args {
				in[i] = ua.MustVariant(a)
			}
			res, err := cl.Call(context.Background(), &ua.CallMethodRequest{ObjectID: ua.NewStringNodeID(f.ns.CM, "cm.File"),
				MethodID: ua.NewStringNodeID(f.ns.CM, "cm.File."+name), InputArguments: in})
			require.NoError(t, err)
			require.Equal(t, ua.StatusOK, res.StatusCode)
			return res.OutputArguments
		}
		h := call("Open", uint8(0x01))[0].Value().(uint32)
		data, _ = call("Read", h, int32(1<<20))[0].Value().([]byte)
		call("Close", h)
		sets, err := fxcm.DecodeFile(data)
		require.NoError(t, err)
		for _, s := range sets {
			if s.BrowseName == "Secured" {
				return s
			}
		}
		t.Fatal("no set")
		return nil
	}
	var whole uint64
	for _, tc := range []struct {
		c    *opcua.Client
		want any
	}{{testutil.NewEncryptedClient(t, fmt.Sprintf("opc.tcp://localhost:%d", f.srv.Port())), "hunter2"}, {f.client(t, "urn:test:plain", false), nil}} {
		c := read(tc.c)
		s := c.SecurityKeyServer
		ac, flow := c.AutomationComponentConfigurations[0], c.CommunicationFlows[0].(*uafx.PubSubCommunicationFlowConfigurationConf)
		pubsub := ac.CommunicationModelConfig.(*uafx.PubSubCommunicationModelConfiguration).PubSubConfiguration
		require.Equal(t, "G1", s.SecurityGroups[0].SecurityGroupID)
		for i, props := range [][]*ua.KeyValuePair{s.SecurityGroups[0].GroupProperties, s.PubSubKeyPushTargets[0].PushTargetProperties,
			s.SksProperties, c.ConnectionConfigurationSetProperties, c.ServerAddresses[0].ServerProperties, ac.AutomationComponentProperties,
			ac.AssetVerification[len(ac.AssetVerification)-1].AssetProperties, pubsub.ConfigurationProperties, pubsub.SecurityGroups[0].GroupProperties,
			flow.FlowProperties, flow.SubscriberConfigurations[len(flow.SubscriberConfigurations)-1].SubscriberProperties,
			c.Connections[0].ConnectionProperties, c.Connections[0].Endpoint1.EndpointProperties, c.Connections[0].Endpoint2.EndpointProperties} {
			require.Len(t, props, 2)
			require.Equal(t, "password", props[0].Key.Name)
			require.Equal(t, tc.want, props[0].Value.Value(), i)
		}
		require.Nil(t, c.ServerAddresses[1].ServerProperties, "none stay none")
		size, err := tc.c.Node(ua.NewStringNodeID(f.ns.CM, "cm.File.Size")).Value(context.Background())
		require.NoError(t, err)
		if tc.want != nil {
			whole = uint64(len(data))
		}
		require.Equal(t, whole, size.Value(), "the Size is that of the whole file")
		meta := pubsub.PublishedDataSets[0].DataSetMetaData.Fields[0]
		require.Equal(t, "hunter2", meta.Properties[0].Value.Value(), "the Properties of a field are not left out")
	}
}
