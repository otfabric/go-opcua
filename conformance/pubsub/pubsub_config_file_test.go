// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/pubsub/remote"
	"github.com/otfabric/go-opcua/pubsub/transport"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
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
