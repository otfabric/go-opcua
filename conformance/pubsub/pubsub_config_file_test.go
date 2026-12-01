// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/pubsub/remote"
	"github.com/otfabric/go-opcua/pubsub/transport"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uamethod"
)

// TestPubSub_ConfigurationFileEncryption: the PubSubConfiguration file is read and
// written over an encrypted channel only. It is the policy of this library for the
// properties, which "may contain information that should not be visible outside the
// configuration tools and PubSub applications" (OPC 10000-14 §6.2.2); §9.1.3.7.1
// defines the access through FileType and has no such requirement.
func TestPubSub_ConfigurationFileEncryption(t *testing.T) {
	parallel(t)
	ctx := context.Background()
	_, url := newServer(t, testutil.AdminRoles(), testutil.Encrypted(), server.WithPubSub(nil))
	cfg, refs := &ua.PubSubConfiguration2DataType{PublishedDataSets: []*ua.PublishedDataSetDataType{pubsub.PublishedActions("ds", []pubsub.Field{{Name: "A", Type: ua.TypeIDInt32}}, nil, pubsub.ActionTargetOf(1, "Run"))}},
		[]*ua.PubSubConfigurationRefDataType{remote.Ref(ua.PubSubConfigurationRefMaskElementAdd, ua.PubSubConfigurationRefMaskReferencePubDataset, 0, 0, 0)}

	plain := remote.New(newClient(t, url))
	_, err := plain.ReadConfiguration(ctx)
	require.ErrorIs(t, err, ua.StatusBadSecurityModeInsufficient)
	_, err = plain.UpdateConfiguration(ctx, cfg, refs, true)
	require.ErrorIs(t, err, ua.StatusBadSecurityModeInsufficient)
	_, err = plain.ReserveIDs(ctx, transport.ProfileUDPUADP, 1, 1)
	require.NoError(t, err)

	r := remote.New(testutil.NewEncryptedClient(t, url))
	res, err := r.UpdateConfiguration(ctx, cfg, refs, true)
	require.NoError(t, err)
	require.True(t, res.ChangesApplied)
	got, err := r.ReadConfiguration(ctx)
	require.NoError(t, err)
	require.Len(t, got.PublishedDataSets, 1)
}

// TestPubSub_InlineCredentials: by the policy of this library the configuration Methods
// of OPC 10000-14 take an inline credential, such as the password of a broker, over an
// encrypted channel only, and the client does not send it over another. Without one they
// work over any channel.
func TestPubSub_InlineCredentials(t *testing.T) {
	parallel(t)
	ctx := context.Background()
	srv, url := newServer(t, testutil.AdminRoles(), testutil.Encrypted(), server.WithPubSub(nil))
	conn := func(name string, password any) *ua.PubSubConnectionDataType {
		c := pubsub.UDPConnection(name, "opc.udp://127.0.0.1:14843", uint16(1))
		c.Enabled = false
		c.ConnectionProperties = []*ua.KeyValuePair{{Key: &ua.QualifiedName{Name: "password"}, Value: ua.MustVariant(password)}}
		return c
	}
	add := func(c *opcua.Client, conn *ua.PubSubConnectionDataType) ua.StatusCode {
		in := uamethod.PublishSubscribeTypeAddConnectionInput{Configuration: conn}
		res, err := c.Call(ctx, &ua.CallMethodRequest{ObjectID: ua.NewNumericNodeID(0, id.PublishSubscribe), MethodID: ua.NewNumericNodeID(0, id.PublishSubscribeAddConnection), InputArguments: in.Pack()})
		require.NoError(t, err)
		return res.StatusCode
	}
	plain := newClient(t, url)
	require.False(t, plain.ChannelEncrypted())
	require.Equal(t, ua.StatusOK, add(plain, conn("none", nil)))
	require.Equal(t, ua.StatusBadSecurityModeInsufficient, add(plain, conn("raw", "hunter2")))
	_, err := remote.New(plain).AddConnection(ctx, conn("client", "hunter2"))
	require.ErrorIs(t, err, uamethod.ErrNotEncrypted)
	require.Len(t, srv.PubSub().Configuration().Connections, 1)

	enc := testutil.NewEncryptedClient(t, url)
	require.True(t, enc.ChannelEncrypted())
	_, err = remote.New(enc).AddConnection(ctx, conn("client", "hunter2"))
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, add(enc, conn("raw", "hunter2")))
	require.Len(t, srv.PubSub().Configuration().Connections, 3)
}
