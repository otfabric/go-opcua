package server_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// TestPubSubHookOffLock: the PubSubConfigurationHook runs in the PubSub
// transaction without a lock of the server, and an UpdatePubSubConfiguration
// that waits for the transaction ends its wait with the context of the call.
func TestPubSubHookOffLock(t *testing.T) {
	t.Parallel()
	b := newBridgeServer(t, server.WithPubSub(nil))
	in, release := make(chan struct{}), make(chan struct{})
	b.srv.SetPubSubConfigurationHook(funcHook{f: func(*server.PubSubChange) error {
		close(in)
		<-release
		return nil
	}})
	done := make(chan error, 1)
	go func() {
		done <- b.srv.ChangePubSubConfiguration(func(rt *pubsub.PubSub) error {
			_, err := rt.AddConnection(pubsub.UDPConnection("H", psURL("H"), uint16(5)))
			return err
		})
	}()
	<-in

	// A Method call goes on while the hook runs.
	require.Equal(t, ua.StatusBadTimeout, b.call(t, func(ctx context.Context) ua.StatusCode {
		ctx, cancel := context.WithCancel(ctx)
		cancel()
		_, sc := b.srv.UpdatePubSubConfiguration(ctx, bridgeConfig("A"), true,
			[]*ua.PubSubConfigurationRefDataType{{ConfigurationMask: refAdd | refConn}})
		return sc
	}))
	close(release)
	require.NoError(t, <-done)
	_, ok := b.srv.PubSub().Lookup(pubsub.KindConnection, pubsub.Root, "H")
	require.True(t, ok)
	_, ok = b.srv.PubSub().Lookup(pubsub.KindConnection, pubsub.Root, "A")
	require.False(t, ok, "the update that gave up changed nothing")
}
