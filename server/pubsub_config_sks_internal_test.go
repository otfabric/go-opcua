// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	pubsubsec "github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/ua"
)

// TestPubSubConfigurationSKSInternal: what the Call service and the lock of
// the KeyService do not let happen over the wire.
func TestPubSubConfigurationSKSInternal(t *testing.T) {
	h, _ := newPushModel(t)
	// A caller whose session is gone.
	f := &configFile{m: &pubsubModel{s: h.srv}}
	require.Equal(t, ua.StatusBadSessionIDInvalid, f.authorizeSKS(pushCaller(ua.MessageSecurityModeSignAndEncrypt), h,
		pubsubsec.OpAddSecurityGroup, "g", id.PublishSubscribeSecurityGroupsAddSecurityGroup))

	// Objects that were removed meanwhile.
	null := ua.NewTwoByteNodeID(0)
	for _, kind := range []int{pathSecurityGroup, pathPushTarget} {
		require.Equal(t, null, f.nodeOfPath(true, configPath{sks: kind, names: []string{"none"}}))
	}
	h.srv.ps.sks.Store(nil)
	require.Equal(t, null, f.nodeOfPath(true, configPath{sks: pathSecurityGroup, names: []string{"none"}}))
	h.modifyGroupNode("none")
	require.NoError(t, h.ks.AddSecurityGroup(pubsubsec.SecurityGroupConfig{SecurityGroupID: "g", SecurityPolicyURI: pubsubsec.PolicyURIAes128CTR, KeyLifetime: time.Hour}))
	n := h.srv.Node(ua.NewStringNodeID(h.ns.ID(), "SecurityGroup/g/KeyLifetime"))
	require.NotNil(t, n)
	require.NoError(t, h.ks.RemoveSecurityGroup("g"))
	require.Equal(t, 3_600_000.0, n.Value().Value.Value())
}

// TestPubSubConfigurationFileTouched: a change of a SecurityGroup or push
// target is a change of the configuration file (OPC 10000-14 §9.1.3.7.1).
func TestPubSubConfigurationFileTouched(t *testing.T) {
	h, p := newPushModel(t)
	h.srv.touchConfigFile() // a server without PubSub
	f := &configFile{m: &pubsubModel{s: h.srv}}
	var err error
	f.file, err = h.srv.NewFile(FileConfig{Backend: &SnapshotFile{Content: func(context.Context) ([]byte, error) { return nil, nil }}})
	require.NoError(t, err)
	f.m.file = f
	h.srv.ps.mu.Lock()
	h.srv.ps.model = f.m
	h.srv.ps.mu.Unlock()
	cleanup.Register(t, func() {
		h.srv.ps.mu.Lock()
		h.srv.ps.model = nil
		h.srv.ps.mu.Unlock()
	})
	touched := func(want bool, change func()) {
		t.Helper()
		f.modified.Store(0)
		change()
		require.Equal(t, want, f.modified.Load() != 0)
	}
	cfg := pubsubsec.SecurityGroupConfig{SecurityGroupID: "g", SecurityPolicyURI: pubsubsec.PolicyURIAes128CTR, KeyLifetime: time.Hour}
	touched(true, func() { require.NoError(t, h.ks.AddSecurityGroup(cfg)) })
	touched(false, func() { require.NoError(t, h.ks.ForceKeyRotation("g")) })
	target := pubsubsec.PushTarget{ApplicationURI: "urn:t", EndpointURL: "opc.tcp://h:4840", SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256, RequestedKeyCount: 3, RetryInterval: time.Minute}
	touched(true, func() { require.NoError(t, p.AddPushTarget(target)) })
	touched(true, func() {
		_, err := p.ConnectSecurityGroup("urn:t", "g")
		require.NoError(t, err)
	})
	touched(true, func() { require.NoError(t, p.RemovePushTarget("urn:t")) })
	touched(true, func() { require.NoError(t, h.ks.RemoveSecurityGroup("g")) })
}
