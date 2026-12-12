// SPDX-License-Identifier: MIT

package fxserver_test

import (
	"bytes"
	"context"
	"log/slog"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
	"github.com/otfabric/go-opcua/uafx/fxserver"
	"github.com/otfabric/go-opcua/uafx/fxstore"
)

// lockedBuffer is a bytes.Buffer for a logger used by several goroutines.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// TestEstablishConnections_ControlAuthorizerFails checks a ControlAuthorizer
// that panics or ends its goroutine on the EstablishControlCmd of a call
// that created a ConnectionEndpoint before: the call is rolled back, the
// endpoint does not stay, the failure is logged, and the same call
// completes afterwards. A panic refuses the control with Bad_InternalError.
func TestEstablishConnections_ControlAuthorizerFails(t *testing.T) {
	t.Parallel()
	for _, exit := range []bool{false, true} {
		name := "panics"
		if exit {
			name = "exits"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var armed atomic.Bool
			logs := &lockedBuffer{}
			f := newControlFX(t, fxserver.ConnectionOptions{
				Logger: slog.New(callback.SyncHandler{Handler: slog.NewTextHandler(logs, nil)}),
				ControlAuthorizer: func(_ context.Context, r fxserver.ControlRequest) ua.StatusCode {
					if r.Operation == fxserver.ControlEstablish && armed.CompareAndSwap(true, false) {
						if exit {
							runtime.Goexit()
						}
						panic("test: ControlAuthorizer panics")
					}
					return ua.StatusOK
				},
			})
			before := len(f.conns.Endpoints())
			armed.Store(true)
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			res, err := uafx.EstablishConnections(ctx, f.c, f.id(ctlID), f.controlRequest("Ctl"))
			cancel()
			if exit {
				require.Contains(t, logs.String(), "EstablishConnections did not complete")
			} else {
				require.NoError(t, err)
				require.Equal(t, ua.StatusUncertain, res.Status)
				er := res.ConnectionEndpointConfigurationResults[0]
				require.Equal(t, ua.StatusBadInternalError, er.EstablishControlResult[0])
				require.True(t, er.ConnectionEndpointID == nil || er.ConnectionEndpointID.Equal(ua.NewTwoByteNodeID(0)), "the endpoint was not deleted")
				require.Contains(t, logs.String(), "the ControlAuthorizer panicked")
			}
			require.Len(t, f.conns.Endpoints(), before, "the endpoint of the failed call stayed")

			res, err = uafx.EstablishConnections(context.Background(), f.c, f.id(ctlID), f.controlRequest("Ctl"))
			require.NoError(t, err)
			require.Equal(t, ua.StatusOK, res.Status)
			require.Len(t, f.conns.Endpoints(), before+1)
		})
	}
}

// TestCloseConnections_ControlAuthorizerFails checks a ControlAuthorizer that
// panics or ends its goroutine on the release of a ControlGroup by a
// CloseConnections with Remove: nothing is closed, and the same call
// completes afterwards. A panic refuses the element with Bad_InternalError.
func TestCloseConnections_ControlAuthorizerFails(t *testing.T) {
	t.Parallel()
	for _, exit := range []bool{false, true} {
		name := "panics"
		if exit {
			name = "exits"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var armed atomic.Bool
			f := newControlFX(t, fxserver.ConnectionOptions{
				ControlAuthorizer: func(_ context.Context, r fxserver.ControlRequest) ua.StatusCode {
					if r.Operation == fxserver.ControlCloseRemove && armed.CompareAndSwap(true, false) {
						if exit {
							runtime.Goexit()
						}
						panic("test: ControlAuthorizer panics")
					}
					return ua.StatusOK
				},
			})
			res, err := uafx.EstablishConnections(context.Background(), f.c, f.id(ctlID), f.controlRequest("Ctl"))
			require.NoError(t, err)
			require.Equal(t, ua.StatusOK, res.Status)
			ep := res.ConnectionEndpointConfigurationResults[0].ConnectionEndpointID
			n := len(f.conns.Endpoints())

			armed.Store(true)
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			sc, results, err := uafx.CloseConnections(ctx, f.c, f.id(ctlID), []*ua.NodeID{ep}, true)
			cancel()
			if !exit {
				require.NoError(t, err)
				require.Equal(t, ua.StatusUncertain, sc)
				require.Equal(t, []ua.StatusCode{ua.StatusBadInternalError}, results)
			}
			require.Len(t, f.conns.Endpoints(), n, "an endpoint was closed")

			sc, _ = f.close(t, true, ep)
			require.Equal(t, ua.StatusOK, sc)
			require.Len(t, f.conns.Endpoints(), n-1)
		})
	}
}

// exitingStore is a Store whose next Apply, when armed, writes and then
// panics or ends its goroutine.
type exitingStore struct {
	fxstore.Store
	armed atomic.Int32 // 1 panics, 2 ends the goroutine
}

func (s *exitingStore) Apply(ctx context.Context, b fxstore.Batch) error {
	err := s.Store.Apply(ctx, b)
	switch s.armed.Swap(0) {
	case 1:
		panic("test: store panics")
	case 2:
		runtime.Goexit()
	}
	return err
}

// TestEstablishConnections_StoreFails checks a Store that panics or ends its
// goroutine in the Apply of the commit point of EstablishConnections, after
// it wrote: the outcome is unknown, the call is rolled back, the store is
// fenced until it follows, and the endpoint can be established afterwards.
func TestEstablishConnections_StoreFails(t *testing.T) {
	t.Parallel()
	for _, mode := range []int32{1, 2} {
		t.Run(map[int32]string{1: "panics", 2: "exits"}[mode], func(t *testing.T) {
			t.Parallel()
			store := &exitingStore{Store: &fxstore.MemoryStore{}}
			f := newFX(t, fxserver.ConnectionOptions{Store: store})
			store.armed.Store(mode)
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			res, err := uafx.EstablishConnections(ctx, f.c, f.id(ctlID), withoutConfiguration(f.persistentRequest("P")))
			cancel()
			if mode == 1 {
				require.NoError(t, err)
				require.Equal(t, ua.StatusUncertain, res.Status)
				require.Equal(t, ua.StatusBadInternalError, res.ConnectionEndpointConfigurationResults[0].ConnectionEndpointResult)
			}
			require.Nil(t, f.endpointNamed("P"))
			require.Eventually(t, func() bool { return !f.conns.Persistence().Store.Fenced }, 10*time.Second, 10*time.Millisecond)
			require.Equal(t, 0, f.conns.Persistence().Records)
			f.persistent(t, "P")
			require.Equal(t, 1, f.conns.Persistence().Records)
		})
	}
}
