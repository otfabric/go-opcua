// SPDX-License-Identifier: MIT

package session

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// TestSession_Limits: CreateSession past the sessions its source may have is
// Bad_TooManySessions (Part 4 §5.7.2), CreateSubscription past the
// per-session or the server-wide limit Bad_TooManySubscriptions (§5.14.2),
// and the limits are published in ServerCapabilities (Part 5 §6.3.2). The
// clients all connect from 127.0.0.1, one source: of the 3 sessions of the
// server it may have 2.
func TestSession_Limits(t *testing.T) {
	_, url := newServer(t,
		server.WithMaxSessions(3),
		server.WithMaxSessionsPerSource(2),
		server.WithMaxSubscriptions(3),
		server.WithMaxSubscriptionsPerSession(2),
	)
	ctx := context.Background()
	c1 := newClient(t, url)
	c2 := newClient(t, url)

	for nid, want := range map[uint32]uint32{
		id.ServerServerCapabilitiesMaxSessions:                3,
		id.ServerServerCapabilitiesMaxSubscriptions:           3,
		id.ServerServerCapabilitiesMaxSubscriptionsPerSession: 2,
	} {
		v, err := c1.Node(ua.NewNumericNodeID(0, nid)).Value(ctx)
		require.NoError(t, err)
		require.Equal(t, want, v.Value(), "capability i=%d", nid)
	}

	c3, err := dialClient(t, url)
	require.ErrorIs(t, err, ua.StatusBadTooManySessions)
	if c3 != nil {
		_ = c3.Close(ctx)
	}

	subscribe := func(c *opcua.Client) error {
		_, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: time.Hour}, make(chan *opcua.PublishNotificationData, 1))
		return err
	}
	require.NoError(t, subscribe(c1))
	require.NoError(t, subscribe(c1))
	require.ErrorIs(t, subscribe(c1), ua.StatusBadTooManySubscriptions, "per session")
	require.NoError(t, subscribe(c2))
	require.ErrorIs(t, subscribe(c2), ua.StatusBadTooManySubscriptions, "server-wide")

	// A closed session frees its place.
	require.NoError(t, c2.Close(ctx))
	eventually(t, func() bool {
		c, err := dialClient(t, url)
		if err != nil {
			return false
		}
		_ = c.Close(ctx)
		return true
	}, "a session place after Close")
}

// TestSession_MaxConnections: a server with a Session on each SecureChannel a
// source may have refuses another one from it, until one is closed. The
// clients all connect from 127.0.0.1: of the 3 connections of the server it
// may have 2.
func TestSession_MaxConnections(t *testing.T) {
	_, url := newServer(t, server.WithMaxConnections(3), server.WithMaxConnectionsPerSource(2))
	ctx := context.Background()
	c1, c2 := newClient(t, url), newClient(t, url)
	_, err := dialClient(t, url)
	require.ErrorIs(t, err, ua.StatusBadTCPServerTooBusy)
	_, err = c1.Node(ua.NewNumericNodeID(0, id.ServerServerStatusState)).Value(ctx)
	require.NoError(t, err)

	require.NoError(t, c2.Close(ctx))
	eventually(t, func() bool {
		c, err := dialClient(t, url)
		if err != nil {
			return false
		}
		return c.Close(ctx) == nil
	}, "a new connection once one is closed")
}

// TestSession_LimitReclaimsAbandoned: a client that loses its connection
// leaves its session behind until the session times out. A full server
// closes the session whose secure channel is gone to make room for a new
// client; a session on an open channel stays (TestSession_Limits).
func TestSession_LimitReclaimsAbandoned(t *testing.T) {
	_, url := newServer(t, server.WithMaxSessions(1))
	ctx := context.Background()
	proxy := testutil.NewChaosProxy(t, strings.TrimPrefix(url, "opc.tcp://"), 1)
	lost := newClient(t, proxy.EndpointURL(), opcua.SessionTimeout(30*time.Minute))
	_, err := lost.Node(ua.NewNumericNodeID(0, id.ServerServerStatusState)).Value(ctx)
	require.NoError(t, err)

	// The connection goes, the session stays on the server.
	proxy.SetRefuse(true)
	proxy.DropAll()

	var c *opcua.Client
	eventually(t, func() bool {
		c, err = dialClient(t, url)
		return err == nil
	}, "a new session once the old one's channel is gone")
	_, err = c.Node(ua.NewNumericNodeID(0, id.ServerServerStatusState)).Value(ctx)
	require.NoError(t, err)

	// The server is full again, of a session on an open channel.
	other, err := dialClient(t, url)
	require.ErrorIs(t, err, ua.StatusBadTooManySessions)
	if other != nil {
		_ = other.Close(ctx)
	}
}

// TestSession_UnactivatedSessionsClosed: a session that is not activated
// gives way to a new one. A SecureChannel with
// WithMaxUnactivatedSessionsPerChannel of them loses the oldest to the next
// CreateSession; a full server closes the oldest of any channel: "the Server
// shall close the oldest Session that is not activated before reaching the
// maximum number of supported Sessions" (OPC 10000-4 §5.7.2). Its
// ActivateSession fails with Bad_SessionIdInvalid; activated sessions stay.
func TestSession_UnactivatedSessionsClosed(t *testing.T) {
	_, url := newServer(t, server.WithMaxSessions(5), server.WithMaxUnactivatedSessionsPerChannel(2),
		server.WithMaxSessionsPerSource(4)) // all clients are of one source
	ctx := context.Background()
	c := newClient(t, url)
	create := func() *opcua.Session {
		t.Helper()
		cfg := opcua.DefaultSessionConfig()
		cfg.UserIdentityToken = &ua.AnonymousIdentityToken{PolicyID: "anonymous_none"}
		s, err := c.CreateSession(ctx, cfg)
		require.NoError(t, err)
		return s
	}

	// On one channel: the first of three goes.
	s1, s2, s3 := create(), create(), create()
	require.ErrorIs(t, c.ActivateSession(ctx, s1), ua.StatusBadSessionIDInvalid)

	// The source is full (c, s2, s3 and another client; the clients are all
	// of one source): the next client takes the place of s2, the oldest one
	// that is not activated.
	other := newClient(t, url)
	_, err := other.Node(ua.NewNumericNodeID(0, id.ServerServerStatusState)).Value(ctx)
	require.NoError(t, err)
	third := newClient(t, url)
	require.ErrorIs(t, c.ActivateSession(ctx, s2), ua.StatusBadSessionIDInvalid)
	require.NoError(t, c.ActivateSession(ctx, s3))
	for _, cl := range []*opcua.Client{c, other, third} {
		_, err := cl.Node(ua.NewNumericNodeID(0, id.ServerServerStatusState)).Value(ctx)
		require.NoError(t, err)
	}
}
