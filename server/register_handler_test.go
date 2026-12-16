// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"fmt"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// writeHandler is a Handler of Write that counts its calls and answers each
// WriteValue with sc.
func writeHandler(calls *atomic.Int32, sc ua.StatusCode) server.Handler {
	return func(_ context.Context, _ *uasc.SecureChannel, r ua.Request, _ uint32) (ua.Response, error) {
		calls.Add(1)
		req := r.(*ua.WriteRequest)
		res := &ua.WriteResponse{ResponseHeader: &ua.ResponseHeader{Timestamp: time.Now(), RequestHandle: req.RequestHeader.RequestHandle,
			ServiceDiagnostics: &ua.DiagnosticInfo{}, AdditionalHeader: ua.NewExtensionObject(nil)}}
		for range req.NodesToWrite {
			res.Results = append(res.Results, sc)
		}
		return res, nil
	}
}

// registerServer is a server with a writable Int32 variable, 7, and a log.
func registerServer(t *testing.T) (*server.Server, *ua.NodeID, *syncBuffer) {
	t.Helper()
	log := &syncBuffer{}
	srv, err := server.New(server.EndPoint("localhost", 0), server.InsecureNoSecurity(),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous), server.WithSlogLogger(slog.New(callback.SyncHandler{Handler: slog.NewTextHandler(log, nil)})))
	require.NoError(t, err)
	ns := server.NewNodeNameSpace(srv, "urn:go-opcua:test:register")
	v := ns.AddNewVariableStringNode("v", int32(7))
	require.NoError(t, v.SetAttribute(ua.AttributeIDAccessLevel, server.DataValueFromValue(byte(ua.AccessLevelTypeCurrentRead|ua.AccessLevelTypeCurrentWrite))))
	require.NoError(t, v.SetAttribute(ua.AttributeIDUserAccessLevel, server.DataValueFromValue(byte(ua.AccessLevelTypeCurrentRead|ua.AccessLevelTypeCurrentWrite))))
	return srv, v.ID(), log
}

// writeV writes 8 to n and returns its result and the value read back.
func writeV(t *testing.T, srv *server.Server, n *ua.NodeID) (ua.StatusCode, any) {
	t.Helper()
	ctx := context.Background()
	c, err := opcua.NewClient(fmt.Sprintf("opc.tcp://localhost:%d", srv.Port()), opcua.InsecureNoSecurity(), opcua.AutoReconnect(false))
	require.NoError(t, err)
	require.NoError(t, c.Connect(ctx))
	defer func() { _ = c.Close(ctx) }()
	res, err := c.Write(ctx, &ua.WriteRequest{NodesToWrite: []*ua.WriteValue{{NodeID: n, AttributeID: ua.AttributeIDValue,
		Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(int32(8))}}}})
	require.NoError(t, err)
	require.Len(t, res.Results, 1)
	rr, err := c.Read(ctx, &ua.ReadRequest{NodesToRead: []*ua.ReadValueID{{NodeID: n, AttributeID: ua.AttributeIDValue}}})
	require.NoError(t, err)
	require.Len(t, rr.Results, 1)
	return res.Results[0], rr.Results[0].Value.Value()
}

// TestRegisterHandlerBeforeStart: a handler registered before Start replaces
// the server's own handler of the service, and one registered before it for
// the same service: only the last one is called.
func TestRegisterHandlerBeforeStart(t *testing.T) {
	t.Parallel()
	srv, n, log := registerServer(t)
	var first, last atomic.Int32
	srv.RegisterHandler(id.WriteRequestEncodingDefaultBinary, writeHandler(&first, ua.StatusBadNotWritable))
	srv.RegisterHandler(id.WriteRequestEncodingDefaultBinary, writeHandler(&last, ua.StatusBadUserAccessDenied))
	require.NoError(t, srv.Start(context.Background()))
	cleanup.Register(t, func() { _ = srv.Close() })

	sc, v := writeV(t, srv, n)
	assert.Equal(t, ua.StatusBadUserAccessDenied, sc, "the last handler answers")
	assert.Equal(t, int32(1), last.Load())
	assert.Zero(t, first.Load(), "replaced")
	assert.Equal(t, int32(7), v, "the server's Write did not run")
	assert.NotContains(t, log.String(), "RegisterHandler")
}

// TestRegisterHandlerAfterStart: after Start the server keeps its handlers,
// also when it is started again; RegisterHandler logs a warning.
func TestRegisterHandlerAfterStart(t *testing.T) {
	t.Parallel()
	srv, n, log := registerServer(t)
	require.NoError(t, srv.Start(context.Background()))
	cleanup.Register(t, func() { _ = srv.Close() })
	var calls atomic.Int32
	srv.RegisterHandler(id.WriteRequestEncodingDefaultBinary, writeHandler(&calls, ua.StatusBadUserAccessDenied))
	assert.Contains(t, log.String(), "RegisterHandler after Start changes nothing")

	sc, v := writeV(t, srv, n)
	assert.Equal(t, ua.StatusOK, sc, "the server's Write")
	assert.Equal(t, int32(8), v)
	assert.Zero(t, calls.Load())
}

// TestRegisterHandlerOutsideTheLock: a registered handler runs without the
// lock of the request order: another session is served while it waits.
func TestRegisterHandlerOutsideTheLock(t *testing.T) {
	t.Parallel()
	srv, n, _ := registerServer(t)
	read := make(chan struct{})
	var calls atomic.Int32
	inner := writeHandler(&calls, ua.StatusOK)
	srv.RegisterHandler(id.WriteRequestEncodingDefaultBinary, func(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
		select {
		case <-read:
		case <-time.After(20 * time.Second):
		}
		return inner(ctx, sc, r, reqID)
	})
	require.NoError(t, srv.Start(context.Background()))
	cleanup.Register(t, func() { _ = srv.Close() })
	written := make(chan ua.StatusCode, 1)
	go func() {
		st, _ := writeV(t, srv, n)
		written <- st
	}()
	ctx := context.Background()
	c, err := opcua.NewClient(fmt.Sprintf("opc.tcp://localhost:%d", srv.Port()), opcua.InsecureNoSecurity(), opcua.AutoReconnect(false), opcua.RequestTimeout(5*time.Second))
	require.NoError(t, err)
	require.NoError(t, c.Connect(ctx))
	defer func() { _ = c.Close(ctx) }()
	start := time.Now()
	_, err = c.ReadValue(ctx, n)
	require.NoError(t, err)
	require.Less(t, time.Since(start), 10*time.Second, "served while the handler waits")
	close(read)
	require.Equal(t, ua.StatusOK, <-written)
}

// otherResponse is a Response of the application, not of package ua.
type otherResponse struct{ h *ua.ResponseHeader }

func (o *otherResponse) Header() *ua.ResponseHeader     { return o.h }
func (o *otherResponse) SetHeader(h *ua.ResponseHeader) { o.h = h }

// embeddingResponse embeds a Response of package ua; its Header could be
// the application's.
type embeddingResponse struct{ *ua.WriteResponse }

// TestRegisterHandlerOtherResponse: a Response that is not a non-nil
// pointer of package ua fails the request.
func TestRegisterHandlerOtherResponse(t *testing.T) {
	t.Parallel()
	for name, resp := range map[string]ua.Response{
		"other":     &otherResponse{h: &ua.ResponseHeader{}},
		"embedding": embeddingResponse{&ua.WriteResponse{ResponseHeader: &ua.ResponseHeader{}}},
		"nil":       (*ua.WriteResponse)(nil),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv, _, log := registerServer(t)
			srv.RegisterHandler(id.WriteRequestEncodingDefaultBinary, func(context.Context, *uasc.SecureChannel, ua.Request, uint32) (ua.Response, error) {
				return resp, nil
			})
			require.NoError(t, srv.Start(context.Background()))
			cleanup.Register(t, func() { _ = srv.Close() })
			ctx := context.Background()
			c, err := opcua.NewClient(fmt.Sprintf("opc.tcp://localhost:%d", srv.Port()), opcua.InsecureNoSecurity(), opcua.AutoReconnect(false))
			require.NoError(t, err)
			require.NoError(t, c.Connect(ctx))
			defer func() { _ = c.Close(ctx) }()
			_, err = c.Write(ctx, &ua.WriteRequest{NodesToWrite: []*ua.WriteValue{{NodeID: ua.NewStringNodeID(1, "x"), AttributeID: ua.AttributeIDValue,
				Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(int32(8))}}}})
			require.ErrorIs(t, err, ua.StatusBadInternalError)
			assert.Contains(t, log.String(), "not one of package ua")
		})
	}
}
