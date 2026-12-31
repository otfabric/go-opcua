// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"encoding/binary"
	"math"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/decodemem"
	"github.com/otfabric/go-opcua/internal/testutil/shaped"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
	"github.com/stretchr/testify/require"
)

// nullValues is a Call with n null Variants: two bytes each in a message, and
// about 70 times that in memory.
func nullValues(n int) *ua.CallRequest {
	args := make([]*ua.Variant, n)
	for i := range args {
		args[i] = &ua.Variant{}
	}
	return &ua.CallRequest{RequestHeader: &ua.RequestHeader{Timestamp: time.Now()}, MethodsToCall: []*ua.CallMethodRequest{{
		ObjectID: ua.NewNumericNodeID(0, id.Server), MethodID: ua.NewNumericNodeID(0, id.Server), InputArguments: args,
	}}}
}

func liveHeap() int64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return int64(m.HeapAlloc)
}

// TestRequestMemory_ManyConnections: a request waits for its memory before it
// is decoded: connections whose requests wait hold their messages, not what
// they decode to.
func TestRequestMemory_ManyConnections(t *testing.T) {
	const connections, values = 24, 100000 // 0.1 MB each, 7 MB decoded
	l, waited := testInflightLimiter(1000, 1<<20)
	var other inflightHolder
	require.True(t, l.admit(context.Background(), nil, &other, 2<<20, 0, transportTCP), "all there is")
	pairs := make([]*brokerPair, connections)
	for i := range pairs {
		pairs[i] = newBrokerPair(t, func(p *brokerPair) { p.w.inflight = &inflightRequests{lim: l} })
	}
	reqs := make([]*ua.CallRequest, connections)
	args := nullValues(values).MethodsToCall
	for i := range reqs {
		reqs[i] = &ua.CallRequest{RequestHeader: &ua.RequestHeader{Timestamp: time.Now()}, MethodsToCall: args}
	}
	before := liveHeap()
	for i, p := range pairs {
		_ = p.call(reqs[i])
	}
	for range pairs {
		<-waited
	}
	require.Less(t, liveHeap()-before, int64(connections*2<<20), "decoded they are %d MB", connections*7)
	requireUsage(t, l, 1, 2<<20)
	for _, p := range pairs {
		p.cancel()
		<-p.received
	}
	l.release(&other, 2<<20, 0)
	requireUsage(t, l, 0, 0)
	require.Zero(t, l.active)
	require.Zero(t, l.loaded)
	require.Zero(t, l.large)
	require.Zero(t, l.waiters)
}

// TestRequestMemory_Corrected: once decoded a request counts with what it
// takes, also one that takes more than its length lets expect.
func TestRequestMemory_Corrected(t *testing.T) {
	l, _ := testInflightLimiter(1000, 1<<30)
	p := newBrokerPair(t, func(p *brokerPair) { p.w.inflight = &inflightRequests{lim: l} })
	usage := func(n int) int64 {
		var b int64
		require.Eventually(t, func() bool {
			var got int
			got, b, _ = l.usage()
			return got == n && len(p.w.slots) == n && l.large == 0
		}, 30*time.Second, time.Millisecond)
		return b
	}
	_ = p.call(cwReadRequest())
	first := usage(1)
	require.Less(t, first, int64(1000), "of a message of about 60 bytes")

	_ = p.call(&ua.WriteRequest{RequestHeader: &ua.RequestHeader{Timestamp: time.Now()}, NodesToWrite: []*ua.WriteValue{{
		NodeID: ua.NewTwoByteNodeID(1), Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: shaped.Booleans(2000)},
	}}})
	_ = p.call(cwReadRequest())
	require.Eventually(t, func() bool { n, b, _ := l.usage(); return n == 3 && b > 1<<20 }, 30*time.Second, time.Millisecond,
		"counted with more than was admitted at first")
	p.w.close()
	<-p.received
	requireUsage(t, l, 0, 0)
	require.Zero(t, l.large)
}

// TestRequestMemory_OpenSecureChannel: the memory of an OpenSecureChannel
// request is given back once it is answered, and it never waits for requests.
func TestRequestMemory_OpenSecureChannel(t *testing.T) {
	l, _ := testInflightLimiter(1, 1)
	var other inflightHolder
	require.True(t, l.admit(context.Background(), nil, &other, 1<<20, 0, transportTCP))
	p := newBrokerPair(t, func(p *brokerPair) { p.w.inflight = &inflightRequests{lim: l} })
	require.NoError(t, p.csc.Renew(context.Background()))
	require.Eventually(t, func() bool { _, b, _ := l.usage(); return b == 1<<20 }, 30*time.Second, time.Millisecond)

	// A large one waits, and gives up with its channel.
	ctx, cancel := context.WithCancel(context.Background())
	require.True(t, l.admit(ctx, nil, &inflightHolder{}, 3<<20, 0, transportTCP), "the only large one")
	cancel()
	w := newChannelWriter(nil, nil, silentLogger(), 0, 4)
	w.inflight = &inflightRequests{lim: l}
	require.ErrorIs(t, p.cb.admitDecode(ctx, w, "OPN", 1, nil, 2<<20), errDecodeEnded)
	w = newChannelWriter(nil, nil, silentLogger(), 0, 4)
	w.inflight = &inflightRequests{lim: l}
	w.close()
	require.ErrorIs(t, p.cb.admitDecode(context.Background(), w, "OPN", 1, nil, 2<<20), errDecodeEnded)
}

// TestRequestMemory_LargeFirst: the first request of a holder waits for the
// memory of others only when it is large, and never when it is the only large
// one.
func TestRequestMemory_LargeFirst(t *testing.T) {
	const large = smallRequestBytes + 1
	l, waited := testInflightLimiter(100, 10)
	ctx := context.Background()
	var a, b, c inflightHolder
	require.True(t, l.admit(ctx, nil, &a, large, 0, transportTCP))
	require.True(t, l.admit(ctx, nil, &c, smallRequestBytes, 0, transportTCP))
	got := admitAsync(ctx, l, nil, &b, large)
	<-waited
	requirePending(t, got)
	l.release(&a, large, 0)
	require.True(t, <-got)
	l.release(&b, large, 0)
	l.release(&c, smallRequestBytes, 0)
	requireUsage(t, l, 0, 0)
	require.Zero(t, l.large)
}

// TestRequestMemory_RefusedClient: a request of a client whose certificate is
// not accepted any more is dropped without a slot.
func TestRequestMemory_RefusedClient(t *testing.T) {
	l, _ := testInflightLimiter(10, 1<<30)
	c, w := newChannelBroker(silentLogger(), "", nil), newChannelWriter(nil, nil, silentLogger(), 0, 4)
	w.inflight = &inflightRequests{lim: l}
	require.True(t, w.decode(context.Background(), 100))
	w.refused.Store(true)
	require.ErrorIs(t, c.admitDecode(context.Background(), w, "MSG", 7, nil, 200), errRequestDropped)
	w.dropDecoding()
	require.Empty(t, w.slots)
	requireUsage(t, l, 0, 0)
	w.refused.Store(false)

	ended, cancel := context.WithCancel(context.Background())
	cancel()
	for range cap(w.slots) {
		w.slots <- struct{}{}
	}
	require.ErrorIs(t, c.admitDecode(ended, w, "MSG", 7, nil, 200), errDecodeEnded)
}

// TestRequestMemory_NotServed: a message that is no request, and a request of a
// client that is refused while it is decoded, give back what they had.
func TestRequestMemory_NotServed(t *testing.T) {
	l, _ := testInflightLimiter(10, 1<<30)
	decoding := make(chan struct{}, 1)
	p := newBrokerPair(t, func(p *brokerPair) {
		p.w.inflight = &inflightRequests{lim: l}
		p.cb.onRequest = func(*uasc.SecureChannel, *ua.RequestHeader) {
			p.w.refused.Store(true)
			decoding <- struct{}{}
		}
	})
	require.NoError(t, p.csc.SendResponseWithContext(context.Background(), 9, &ua.ReadResponse{ResponseHeader: &ua.ResponseHeader{}}))
	<-decoding // the header of a response begins with a timestamp and a handle
	p.w.refused.Store(false)
	_ = p.call(cwReadRequest())
	<-decoding
	require.Eventually(t, func() bool { n, _, _ := l.usage(); return n == 0 && len(p.w.slots) == 0 }, 30*time.Second, time.Millisecond)
	p.w.close()
	<-p.received
	requireUsage(t, l, 0, 0)
}

// TestRequestMemory_ChannelEnds: a channel that ends while what it read last
// waits for a place gives back what it had, and does not serve that.
func TestRequestMemory_ChannelEnds(t *testing.T) {
	t.Run("an aborted message", func(t *testing.T) {
		l, waited := testInflightLimiter(1, 1<<30)
		p := newBrokerPair(t, func(p *brokerPair) { p.w.inflight = &inflightRequests{lim: l} })
		_ = p.call(cwReadRequest())
		require.Eventually(t, func() bool { n, _, _ := l.usage(); return n == 1 }, 30*time.Second, time.Millisecond)

		// An abort chunk (Part 6 §6.7.3) has a RequestId, and no place yet.
		b := binary.LittleEndian.AppendUint32([]byte("MSGA"), 32)
		for _, v := range []uint32{1, p.csc.SecurityTokenID(), 3, 99, uint32(ua.StatusBadRequestTooLarge), math.MaxUint32} {
			b = binary.LittleEndian.AppendUint32(b, v)
		}
		_, err := p.conn.Write(b)
		require.NoError(t, err)
		<-waited
		p.cancel()
		<-p.received
		requireUsage(t, l, 0, 0)
	})
	t.Run("a request with audit records", func(t *testing.T) {
		var pending atomic.Int64
		var auditing atomic.Bool
		auditing.Store(true)
		pending.Store(20)
		waited := make(chan string, 4)
		l := newInflightLimiter(&serverConfig{maxAuditsInFlight: 10}, &pending, &auditing, func(tr string) { waited <- tr })
		p := newBrokerPair(t, func(p *brokerPair) { p.w.inflight = &inflightRequests{lim: l} })
		for range 2 { // the first one always has its place
			_ = p.call(&ua.WriteRequest{RequestHeader: &ua.RequestHeader{Timestamp: time.Now()}, NodesToWrite: []*ua.WriteValue{{
				NodeID: ua.NewTwoByteNodeID(1), Value: &ua.DataValue{},
			}}})
		}
		<-waited
		p.cancel()
		<-p.received
		n, b, _ := l.usage()
		require.Zero(t, n)
		require.Zero(t, b)
	})
	t.Run("a message without a slot", func(t *testing.T) {
		w := newChannelWriter(nil, nil, silentLogger(), 0, 1)
		require.True(t, w.acquire(context.Background()))
		w.close()
		require.False(t, w.admitted(context.Background(), 1, 0, 0))
	})
}

func TestRequestToken(t *testing.T) {
	req := cwReadRequest()
	req.Header().AuthenticationToken = ua.NewByteStringNodeID(0, []byte("token"))
	b, err := uasc.EncodeServiceMessage(req)
	require.NoError(t, err)
	require.Equal(t, req.Header().AuthenticationToken.String(), requestToken(b).String())
	require.Nil(t, requestToken(nil))
	require.Nil(t, requestToken(b[:5]))
}

// TestRequestMemory_Audits: a request that waits for the audit records of
// others has its place, and gives it back when its channel ends.
func TestRequestMemory_Audits(t *testing.T) {
	var pending atomic.Int64
	waited := make(chan string, 4)
	l := newInflightLimiter(&serverConfig{maxAuditsInFlight: 10}, &pending, nil, func(tr string) { waited <- tr })
	r := &inflightRequests{lim: l}
	w := newChannelWriter(nil, nil, silentLogger(), 0, 4)
	w.inflight, w.transport = r, transportTCP
	ctx, cancel := context.WithCancel(context.Background())
	require.True(t, w.decode(ctx, 100))
	require.True(t, w.admitted(ctx, 1, 50, 8))
	pending.Store(20)
	require.True(t, w.decode(ctx, 100))
	got := make(chan bool, 1)
	go func() { got <- w.admitted(ctx, 2, 50, 1) }()
	require.Equal(t, transportTCP, <-waited)
	n, b, _ := l.usage()
	require.Equal(t, 2, n)
	require.EqualValues(t, 100, b)
	cancel()
	require.False(t, <-got)
	w.unread(1)
	n, b, audits := l.usage()
	require.Zero(t, n)
	require.Zero(t, b)
	require.EqualValues(t, 20, audits)
	require.Empty(t, w.slots)
	require.Empty(t, r.ids)
}

// TestRequestMemory_Address: the requests of opc.https and opcua+uajson count
// their memory for their address from before they are decoded.
func TestRequestMemory_Address(t *testing.T) {
	s := newTestServer()
	s.inflight, _ = testInflightLimiter(100, 1<<20)
	l := s.inflight
	ctx, cancel := context.WithCancel(context.Background())
	body, err := uasc.EncodeServiceMessage(nullValues(30000))
	require.NoError(t, err)

	req, fault, a := s.receiveDirectRequest(ctx, "a", transportHTTPS, body, false)
	require.NotNil(t, req)
	require.Nil(t, fault)
	_, b, _ := l.usage()
	require.Greater(t, b, int64(1<<20))
	require.Equal(t, a.claim.bytes, b, "what it takes, not what it could")
	require.Less(t, b, int64(len(body)*200))

	// Another address waits for the memory of a large request, not of a
	// small one.
	ordinary, err := uasc.EncodeServiceMessage(cwReadRequest())
	require.NoError(t, err)
	req, _, small := s.receiveDirectRequest(ctx, "b", transportHTTPS, ordinary, false)
	require.NotNil(t, req)
	small.release()

	h := &httpsServer{srv: s, readTimeout: 5 * time.Second}
	gone, stop := context.WithCancel(ctx)
	rec := httptest.NewRecorder()
	served := make(chan struct{})
	go func() {
		defer close(served)
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(string(body))).WithContext(gone)
		r.Header.Set("Content-Type", uasc.HTTPSContentType)
		h.ServeHTTP(rec, r)
	}()
	require.Eventually(t, func() bool { l.mu.Lock(); defer l.mu.Unlock(); return l.waiters == 1 }, 30*time.Second, time.Millisecond)
	stop()
	<-served
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)
	require.Equal(t, "1", rec.Header().Get("Retry-After"))

	a.release()
	requireUsage(t, l, 0, 0)
	require.Empty(t, l.addresses)

	// One that takes more than its length lets expect is admitted with that.
	deep, err := uasc.EncodeServiceMessage(&ua.WriteRequest{RequestHeader: &ua.RequestHeader{}, NodesToWrite: []*ua.WriteValue{{
		NodeID: ua.NewTwoByteNodeID(1), Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: shaped.Booleans(2000)},
	}}})
	require.NoError(t, err)
	req, _, a = s.receiveDirectRequest(ctx, "a", transportHTTPS, deep, false)
	require.NotNil(t, req)
	_, b, _ = l.usage()
	require.Greater(t, b, int64(decodemem.Bound(len(deep))))
	a.release()
	requireUsage(t, l, 0, 0)

	// A body that is no request gives its memory back.
	req, fault, none := s.receiveDirectRequest(ctx, "a", transportHTTPS, []byte("x"), false)
	require.Nil(t, req)
	require.NotNil(t, fault)
	none.release()
	none.resize(1)
	requireUsage(t, l, 0, 0)
	cancel()

	// Without a limiter.
	var no *inflightLimiter
	load := no.reserve(ctx, nil, "a", 1, transportHTTPS)
	load.resize(2)
	load.release()
}

// TestJSONMemory: a JSON request counts at least with about what it takes.
func TestJSONMemory(t *testing.T) {
	require.EqualValues(t, 2, jsonMemory([]byte(`""`)))
	require.EqualValues(t, 13, jsonMemory([]byte(`"a,b[\"{,\\"0`)))
	require.EqualValues(t, 7+3*jsonValueMemory, jsonMemory([]byte(`{},[]{x`))-jsonValueMemory)
	require.EqualValues(t, 1<<20+16<<20, jsonMemory([]byte(strings.Repeat(",", 1<<20))))

	s := newTestServer()
	for _, typeID := range []string{"i=525,NodesToBrowse", "i=629,NodesToRead", "i=671,NodesToWrite", "i=749,ItemsToCreate"} {
		typeID, field, _ := strings.Cut(typeID, ",")
		doc := `{"UaTypeId":"` + typeID + `","RequestHeader":{},"` + field + `":[` + strings.Repeat("{},", 20000) + `{}]}`
		before := liveHeap()
		req, fault, took := s.decodeDirectRequest(context.Background(), []byte(doc), true)
		require.Nil(t, fault)
		held := liveHeap() - before
		require.Greater(t, took, held*9/10, typeID)
		runtime.KeepAlive(req)
	}
}
