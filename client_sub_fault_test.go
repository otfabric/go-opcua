// SPDX-License-Identifier: MIT

package opcua_test

import (
	"context"
	"encoding/binary"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
)

// faultingServer makes the server of r answer every Publish request with
// Bad_SubscriptionIdInvalid in the PublishResponse, from when it is armed, and
// every Republish with Bad_MessageNotAvailable: the client recovers its
// subscriptions after every Publish response, and finds no message to
// republish.
type faultingServer struct {
	r  *recoveryRig
	mu sync.Mutex
	on bool
	// faults are the times of the Publish responses changed, transfers those
	// of the TransferSubscriptions requests while armed.
	faults, transfers []time.Time
}

func newFaultingServer(r *recoveryRig) *faultingServer {
	f := &faultingServer{r: r}
	r.answers(func(req ua.Request, res ua.Response) (ua.Response, error) {
		if _, ok := req.(*ua.RepublishRequest); ok && f.armed() {
			return nil, ua.StatusBadMessageNotAvailable
		}
		return res, nil
	})
	r.proxy.SetFrameMangle(testutil.ClientToServer, func(frame []byte) [][]byte {
		if isRequest[*ua.TransferSubscriptionsRequest](frame) {
			f.mu.Lock()
			if f.on {
				f.transfers = append(f.transfers, time.Now())
			}
			f.mu.Unlock()
		}
		return r.message(frame)
	})
	r.proxy.SetFrameMangle(testutil.ServerToClient, func(frame []byte) [][]byte {
		out := r.message(frame)
		if len(out) != 1 || string(out[0][:4]) != "MSGF" || len(out[0]) < messageHeaders {
			return out
		}
		_, msg, err := ua.DecodeService(out[0][messageHeaders:])
		res, ok := msg.(*ua.PublishResponse)
		if err != nil || !ok || !f.armed() {
			return out
		}
		res.ResponseHeader.ServiceResult = ua.StatusBadSubscriptionIDInvalid
		f.mu.Lock()
		f.faults = append(f.faults, time.Now())
		f.mu.Unlock()
		return [][]byte{reencoded(r.t, out[0], res)}
	})
	return f
}

func (f *faultingServer) arm() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.on = true
}

func (f *faultingServer) armed() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.on
}

// counts returns the faults and the transfers so far.
func (f *faultingServer) counts() (faults, transfers []time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.faults), slices.Clone(f.transfers)
}

// isRequest reports whether frame is a message with a request of type T.
func isRequest[T ua.Request](frame []byte) bool {
	if string(frame[:4]) != "MSGF" || len(frame) < messageHeaders {
		return false
	}
	_, msg, err := ua.DecodeService(frame[messageHeaders:])
	_, ok := msg.(T)
	return err == nil && ok
}

// reencoded is frame with res in place of its response.
func reencoded(t *testing.T, frame []byte, res ua.Response) []byte {
	buf := ua.NewBuffer(slices.Clone(frame[:messageHeaders]))
	buf.WriteStruct(ua.NewFourByteExpandedNodeID(0, ua.ServiceTypeID(res)))
	buf.WriteStruct(res)
	if err := buf.Error(); err != nil {
		t.Errorf("response: %v", err)
	}
	out := buf.Bytes()
	binary.LittleEndian.PutUint32(out[4:], uint32(len(out)))
	return out
}

// faulting returns a client with subs subscriptions whose consumers do not
// read, of a server that answers with faults once armed, and the number of
// goroutines before it is.
func faulting(t *testing.T, subs int) (*faultingServer, int) {
	r := newRecoveryRig(t)
	f := newFaultingServer(r)
	ctx := context.Background()
	for range subs {
		// No items: the server sends keep-alives only, so the consumers
		// that do not read hold up no data.
		sub, err := r.c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: 10 * time.Millisecond, MaxKeepAliveCount: 1}, make(chan *opcua.PublishNotificationData))
		require.NoError(t, err)
		cleanup.Register(t, func() { _ = sub.Cancel(ctx) })
	}
	before := runtime.NumGoroutine()
	f.arm()
	return f, before
}

// waitFaults waits until the server answered n Publish requests with a fault.
func (f *faultingServer) waitFaults(n int) {
	require.Eventually(f.r.t, func() bool {
		faults, _ := f.counts()
		return len(faults) >= n
	}, 6*recoveryTimeout, time.Millisecond, "Publish responses")
}

// TestPublishFaultNotifiesBounded: a server that answers every Publish request
// with Bad_SubscriptionIdInvalid, and finds no message to republish, makes the
// client recover again and again and report an error to the subscriptions
// each time. With DeliveryBlock and consumers that do not read, the client
// keeps at most one goroutine per subscription for these errors.
func TestPublishFaultNotifiesBounded(t *testing.T) {
	const subs, faults = 4, 60
	f, before := faulting(t, subs)
	f.waitFaults(faults)
	require.LessOrEqual(t, runtime.NumGoroutine()-before, subs+10, "goroutines after %d faults", faults)
}

// TestSubscriptionRecoveryPaced: such a server does not make the client
// recover at its speed. The recoveries in a row are delayed from the fourth
// on: 10 ms, then twice as long each time (paceSubscriptionRecovery), which
// is a lower bound of the time they take, whatever the speed of the server.
func TestSubscriptionRecoveryPaced(t *testing.T) {
	f, _ := faulting(t, 2)
	require.Eventually(t, func() bool {
		_, transfers := f.counts()
		return len(transfers) >= 8
	}, 6*recoveryTimeout, time.Millisecond, "recoveries")
	_, transfers := f.counts()
	require.GreaterOrEqual(t, transfers[7].Sub(transfers[3]), (10+20+40+80)*time.Millisecond, "recoveries 4 to 8")
}
