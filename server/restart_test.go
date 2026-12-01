// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"net"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/ua"
)

// A server that is started again has the services its handlers are of.
func TestRestart_services(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := rcServer(t)
	require.NoError(t, s.Start(ctx))
	require.ErrorIs(t, s.Start(ctx), ua.StatusBadInvalidState)
	view, query, sub, items := s.view, s.query, s.SubscriptionService, s.MonitoredItemService
	require.NoError(t, s.Close())
	require.NoError(t, s.Start(ctx))
	require.Same(t, view, s.view)
	require.Same(t, query, s.query)
	require.Same(t, sub, s.SubscriptionService)
	require.Same(t, items, s.MonitoredItemService)
}

// A server with PubSub cannot be started again, and listens to nothing then.
func TestRestart_pubSub(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, err := New(EndPoint("localhost", 0), InsecureNoSecurity(), WithPubSub(nil))
	require.NoError(t, err)
	require.NoError(t, s.Start(ctx))
	addr := s.l.Addr().String()
	require.NoError(t, s.Close())
	require.ErrorIs(t, s.Start(ctx), pubsub.ErrClosed)
	_, err = (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	require.Error(t, err)
}

// A server whose reverse connect targets are not valid listens to nothing, and can
// be started when they are.
func TestStart_reverseConnects(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	_, url := rcListener(t)
	s := rcServer(t, WithReverseConnect(url, rcFast))
	valid := s.cfg.reverseConnects[0]
	s.cfg.reverseConnects = append(s.cfg.reverseConnects, reverseConnectSpec{clientURL: "http://"})
	for range 2 {
		require.Error(t, s.Start(ctx))
		require.Nil(t, s.l)
	}
	s.cfg.reverseConnects[1] = valid
	for range 2 {
		require.NoError(t, s.Start(ctx))
		require.Len(t, s.ReverseConnects(), 2)
		rcEventually(t, func() bool { return s.ReverseConnects()[0].State() == ReverseConnectWaiting }, "announced")
		require.NoError(t, s.Close())
		_, err := s.AddReverseConnect(url)
		require.ErrorContains(t, err, "closed")
	}
}

// A server whose PubSub runtime does not start stops what it had started.
func TestStart_pubSubFails(t *testing.T) {
	t.Parallel()
	p := pushPKI(t)
	s, err := New(EndPoint("localhost", 0), InsecureNoSecurity(), WithPubSub(nil), WithLocalDiscoveryServer(), Certificate(p.ServerCert), PrivateKey(p.ServerKey),
		WithPushManagement(PushManagement{TrustList: &ua.TrustListDataType{TrustedCertificates: [][]byte{p.ClientCert}}, Alarms: &CertificateAlarms{}}))
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = s.Close() })
	require.NoError(t, s.PubSub().Close())
	require.ErrorIs(t, s.Start(context.Background()), pubsub.ErrClosed)
	s.disc.wg.Wait()
	s.push.alarms.mu.Lock()
	defer s.push.alarms.mu.Unlock()
	require.Nil(t, s.push.alarms.cancel)
	require.Equal(t, ua.ServerStateFailed, s.Status().State)
}
