// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/channelsec"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/ua"
)

// TestPubSubConfigurationFileChannelOfCall: the channel of every call counts, not
// that of Open (library policy; OPC 10000-14 §9.1.3.7.1): a handle that was opened on
// an encrypted channel is of no use in a call on another one, but can be closed
// there, also by a caller the PubSubAuthorizer denies.
func TestPubSubConfigurationFileChannelOfCall(t *testing.T) {
	t.Parallel()
	conn := pubsub.MQTTConnection("broker", "mqtts://broker.example.com:8883", uint16(1), pubsub.MappingUADP)
	conn.Enabled = false
	conn.ConnectionProperties = []*ua.KeyValuePair{{Key: &ua.QualifiedName{Name: "password"}, Value: ua.MustVariant("hunter2")}}
	denied := false
	s, err := New(EndPoint("localhost", 0), InsecureNoSecurity(), WithPubSub(pubsub.NewConfiguration(nil, conn)),
		WithPubSubAuthorizer(func(context.Context, *MethodCaller, string) ua.StatusCode {
			if denied {
				return ua.StatusBadUserAccessDenied
			}
			return ua.StatusOK
		}))
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = s.Close() })
	require.NoError(t, s.BuildPubSubModel())

	obj := ua.NewNumericNodeID(0, id.PublishSubscribePubSubConfiguration)
	const none, sign, encrypt = ua.MessageSecurityModeNone, ua.MessageSecurityModeSign, ua.MessageSecurityModeSignAndEncrypt
	https := channelsec.Security{Mode: sign, TransportConfidentiality: true, TransportIntegrity: true, ApplicationAuthenticationRequired: true, EncryptionEnabled: true}
	// TLS that something else terminates is none to the server.
	proxied := channelsec.Security{Mode: sign, ApplicationAuthenticationRequired: true, EncryptionEnabled: true}
	signOnly := https
	signOnly.EncryptionEnabled = false
	anyClient := https
	anyClient.Mode, anyClient.ApplicationAuthenticationRequired = none, false
	encrypted := []channelsec.Security{channelsec.Message(encrypt), https}
	weak := []channelsec.Security{channelsec.Message(none), channelsec.Message(sign), proxied, signOnly, anyClient}

	sess := s.sb.NewSession()
	call := func(sec channelsec.Security, method uint32, args ...any) ([]*ua.Variant, ua.StatusCode) {
		ctx := channelsec.NewContext(context.WithValue(context.Background(), methodCallerKey{},
			&MethodCaller{SessionID: sess.ID, SecurityMode: sec.Mode}), sec)
		var in []*ua.Variant
		for _, a := range args {
			in = append(in, ua.MustVariant(a))
		}
		mid := ua.NewNumericNodeID(0, method)
		return s.methods[methodKey(obj, mid)](ctx, obj, mid, in)
	}
	open := func(sec channelsec.Security, mode ua.OpenFileMode) uint32 {
		t.Helper()
		out, sc := call(sec, id.PublishSubscribePubSubConfigurationOpen, byte(mode))
		require.Equal(t, ua.StatusOK, sc)
		return out[0].Value().(uint32)
	}
	low := ua.StatusBadSecurityModeInsufficient
	refs := []*ua.ExtensionObject{}
	for _, sec := range weak {
		for _, mode := range []ua.OpenFileMode{fileModeRead, fileModeRead | fileModeWrite, fileModeWrite | fileModeEraseExisting} {
			_, sc := call(sec, id.PublishSubscribePubSubConfigurationOpen, byte(mode))
			require.Equal(t, low, sc, "%+v", sec)
		}
		require.Zero(t, s.ps.model.file.file.OpenCount())

		h := open(encrypted[0], fileModeRead)
		out, sc := call(sec, id.PublishSubscribePubSubConfigurationRead, h, int32(1<<20))
		require.Equal(t, low, sc, "%+v", sec)
		require.Nil(t, out)
		// Neither has a secret.
		_, sc = call(sec, id.PublishSubscribePubSubConfigurationGetPosition, h)
		require.Equal(t, ua.StatusOK, sc)
		_, sc = call(sec, id.PublishSubscribePubSubConfigurationSetPosition, h, uint64(0))
		require.Equal(t, ua.StatusOK, sc)
		_, sc = call(sec, id.PublishSubscribePubSubConfigurationReserveIDs, "http://opcfoundation.org/UA-Profile/Transport/pubsub-udp-uadp", uint16(1), uint16(0))
		require.Equal(t, ua.StatusOK, sc)
		_, sc = call(sec, id.PublishSubscribePubSubConfigurationClose, h)
		require.Equal(t, ua.StatusOK, sc, "%+v", sec)

		h = open(encrypted[0], fileModeWrite|fileModeEraseExisting)
		_, sc = call(sec, id.PublishSubscribePubSubConfigurationWrite, h, []byte{1})
		require.Equal(t, low, sc, "%+v", sec)
		_, sc = call(sec, id.PublishSubscribePubSubConfigurationCloseAndUpdate, h, false, refs)
		require.Equal(t, low, sc, "%+v", sec)
		_, sc = call(sec, id.PublishSubscribePubSubConfigurationClose, h)
		require.Equal(t, ua.StatusOK, sc, "%+v", sec)
	}
	for _, sec := range encrypted {
		h := open(sec, fileModeRead)
		out, sc := call(sec, id.PublishSubscribePubSubConfigurationRead, h, int32(1<<20))
		require.Equal(t, ua.StatusOK, sc)
		require.Contains(t, string(out[0].Value().([]byte)), "hunter2", "a round trip keeps it")
		// Without the rights: not read any more, but closed.
		denied = true
		_, sc = call(sec, id.PublishSubscribePubSubConfigurationRead, h, int32(10))
		require.Equal(t, ua.StatusBadUserAccessDenied, sc)
		_, sc = call(sec, id.PublishSubscribePubSubConfigurationOpen, byte(fileModeRead))
		require.Equal(t, ua.StatusBadUserAccessDenied, sc)
		_, sc = call(weak[0], id.PublishSubscribePubSubConfigurationClose, h)
		require.Equal(t, ua.StatusOK, sc)
		denied = false
		require.Zero(t, s.ps.model.file.file.OpenCount())
	}

	// The end of the Session releases its handles and its reserved ids, too.
	h := open(encrypted[0], fileModeWrite|fileModeEraseExisting)
	require.NoError(t, s.CloseSession(sess.ID))
	require.Zero(t, s.ps.model.file.file.OpenCount())
	sess = s.sb.NewSession()
	_, sc := call(weak[0], id.PublishSubscribePubSubConfigurationClose, h)
	require.Equal(t, ua.StatusBadInvalidArgument, sc, "the handle of another Session")
	_, sc = call(weak[0], id.PublishSubscribePubSubConfigurationReserveIDs, "http://opcfoundation.org/UA-Profile/Transport/pubsub-udp-uadp", uint16(maxReservedIDs), uint16(0))
	require.Equal(t, ua.StatusOK, sc)
	require.Len(t, s.ps.model.file.reserved, 1)

	// A call without a Session, as of a PubSub Action, closes nothing.
	_, sc = s.methods[methodKey(obj, ua.NewNumericNodeID(0, id.PublishSubscribePubSubConfigurationClose))](context.Background(), obj,
		ua.NewNumericNodeID(0, id.PublishSubscribePubSubConfigurationClose), []*ua.Variant{ua.MustVariant(h)})
	require.Equal(t, ua.StatusBadUserAccessDenied, sc)
}
