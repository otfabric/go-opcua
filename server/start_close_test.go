// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"log/slog"
	"testing"
	"time"

	opcua "github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// slowWriterServer starts a server and has a client write a value whose
// ValueWriter does not return, whatever its context says, before release is
// closed. It returns once that ValueWriter runs.
func slowWriterServer(t *testing.T) (srv *Server, node *ua.NodeID, release chan struct{}) {
	t.Helper()
	srv, err := New(EndPoint("localhost", 0), InsecureNoSecurity(), EnableAuthMode(ua.UserTokenTypeAnonymous))
	require.NoError(t, err)
	ns := NewNodeNameSpace(srv, "urn:test:slow")
	n := NewVariableNode(ua.NewStringNodeID(ns.ID(), "slow"), "slow", int32(1))
	rw := uint8(ua.AccessLevelTypeCurrentRead | ua.AccessLevelTypeCurrentWrite)
	require.NoError(t, n.SetAttribute(ua.AttributeIDAccessLevel, DataValueFromValue(rw)))
	require.NoError(t, n.SetAttribute(ua.AttributeIDUserAccessLevel, DataValueFromValue(rw)))
	ns.AddNode(n)
	entered := make(chan struct{})
	release = make(chan struct{})
	n.SetValueWriter(func(context.Context, *ValueWrite) ua.StatusCode {
		close(entered)
		<-release
		return ua.StatusOK
	})
	require.NoError(t, srv.Start(context.Background()))
	c := startCloseClient(t, srv)
	go func() {
		_, _ = c.WriteValue(context.Background(), n.ID(), &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(int32(2))})
	}()
	<-entered
	return srv, n.ID(), release
}

func startCloseClient(t *testing.T, srv *Server) *opcua.Client {
	t.Helper()
	c, err := opcua.NewClient(srv.Endpoints()[0].EndpointURL, opcua.InsecureNoSecurity(), opcua.AutoReconnect(false), opcua.RequestTimeout(time.Minute))
	require.NoError(t, err)
	require.NoError(t, c.Connect(t.Context()))
	cleanup.Register(t, func() { _ = c.Close(context.Background()) })
	return c
}

// closing waits until a Close of srv runs.
func closing(t *testing.T, srv *Server) *closeRun {
	t.Helper()
	var run *closeRun
	require.Eventually(t, func() bool {
		srv.mu.Lock()
		defer srv.mu.Unlock()
		run = srv.closing
		return run != nil
	}, 30*time.Second, time.Millisecond)
	return run
}

// TestStartDuringClose: Start waits for a Close that waits for application
// code, and the server it starts then serves sessions and subscriptions.
func TestStartDuringClose(t *testing.T) {
	srv, _, release := slowWriterServer(t)
	closed := make(chan error, 1)
	go func() { closed <- srv.Close() }()
	run := closing(t, srv)

	ended, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, srv.Start(ended), context.Canceled, "it does not wait longer than its context")

	started := make(chan error, 1)
	go func() { started <- srv.Start(context.Background()) }()
	select {
	case err := <-started:
		t.Fatalf("Start returned %v during the Close", err)
	case <-run.done:
		t.Fatal("Close did not wait for the ValueWriter")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	require.NoError(t, <-closed)
	require.NoError(t, <-started)
	cleanup.Register(t, func() { _ = srv.Close() })
	require.ErrorIs(t, srv.Start(context.Background()), ua.StatusBadInvalidState, "it runs")

	c := startCloseClient(t, srv)
	sub, err := c.Subscribe(t.Context(), &opcua.SubscriptionParameters{Interval: 100 * time.Millisecond}, make(chan *opcua.PublishNotificationData, 8))
	require.NoError(t, err, "the subscription service is open")
	require.NoError(t, sub.Cancel(t.Context()))
}

// TestCloseDuringClose: a Close during another returns when that one has ended,
// with its result.
func TestCloseDuringClose(t *testing.T) {
	srv, _, release := slowWriterServer(t)
	closed := make(chan error, 1)
	go func() { closed <- srv.Close() }()
	run := closing(t, srv)
	second := make(chan error, 1)
	go func() {
		second <- srv.Close()
		select {
		case <-run.done:
		default:
			t.Error("the second Close returned before the first")
		}
	}()
	select {
	case err := <-second:
		t.Fatalf("the second Close did not wait: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	require.Equal(t, <-closed, <-second)
	require.NoError(t, srv.Close(), "and again")
}

// TestStartDuringStart: one of two Starts at a time starts the server.
func TestStartDuringStart(t *testing.T) {
	srv, err := New(EndPoint("localhost", 0), InsecureNoSecurity())
	require.NoError(t, err)
	require.NoError(t, srv.beginStart(context.Background()))
	require.ErrorIs(t, srv.Start(context.Background()), ua.StatusBadInvalidState)
	srv.endStart()
	require.NoError(t, srv.Start(context.Background()))
	require.NoError(t, srv.Close())
}

// TestReverseConnectWithoutApplicationURI: the target of a server that has no
// ApplicationUri for its ReverseHello (Part 6 §7.1.2.6) is logged as a warning.
func TestReverseConnectWithoutApplicationURI(t *testing.T) {
	for _, uri := range []string{"", "urn:test:named"} {
		var log syncBuffer
		opts := []Option{EndPoint("localhost", 0), InsecureNoSecurity(), SetLogger(slog.New(slog.NewTextHandler(&log, nil)))}
		if uri != "" {
			opts = append(opts, ApplicationURI(uri))
		}
		srv, err := New(opts...)
		require.NoError(t, err)
		require.Equal(t, uri, srv.cfg.applicationURI)
		_, err = srv.AddReverseConnect("opc.tcp://127.0.0.1:1")
		require.NoError(t, err)
		require.NoError(t, srv.Close())
		if uri == "" {
			require.Contains(t, log.String(), "no ApplicationUri")
		} else {
			require.NotContains(t, log.String(), "no ApplicationUri")
		}
	}
}
