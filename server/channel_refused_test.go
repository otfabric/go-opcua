// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
	"github.com/stretchr/testify/require"
)

// A channel whose client certificate is no longer accepted answers the
// requests it has received and takes no new ones.
func TestChannelBroker_RefusedChannelTakesNoRequests(t *testing.T) {
	p := newBrokerPair(t)
	first := p.call(cwReadRequest())
	require.Eventually(t, func() bool { return len(p.w.slots) == 1 }, 30*time.Second, time.Millisecond, "the request was not read")
	p.w.refused.Store(true)
	_ = p.call(cwReadRequest())

	// The renewal is read after the request that is dropped.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	require.NoError(t, p.csc.Renew(ctx))
	require.Len(t, p.w.slots, 1, "the request was taken")

	drained := make(chan struct{})
	go func() {
		defer close(drained)
		p.w.drain(time.Minute)
	}()
	in, ok := p.cb.ReadMessage(ctx)
	require.True(t, ok)
	require.NoError(t, in.w.send(in.reqID, &ua.ReadResponse{ResponseHeader: cwHeader(ua.StatusOK), Results: []*ua.DataValue{}}))
	require.NoError(t, cwWait(t, first).err)
	<-drained
}

func TestChannelWriter_Drain(t *testing.T) {
	w := newChannelWriter(nil, nil, nil, 0, 0)
	w.drain(time.Minute) // nothing in flight
	require.True(t, w.acquire(context.Background()))
	w.drain(20 * time.Millisecond) // given up
	require.Len(t, w.slots, 1)
	w.release()
	w.opening.Store(true)
	w.drain(20 * time.Millisecond) // an OpenSecureChannel request is not answered yet
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		w.drain(time.Minute)
	}()
	w.opening.Store(false)
	<-drained
	w.opening.Store(true)
	w.close()
	w.drain(time.Minute) // the writer has ended
}

// A broker that is closing closes its channels itself.
func TestChannelBroker_RecheckClosed(t *testing.T) {
	cb := newChannelBroker(silentLogger(), "opc.tcp://localhost:1", nil)
	require.NoError(t, cb.Close(context.Background()))
	cb.recheckChannels(func([]byte) certCheck { return certCheck{err: errors.New("not asked")} }, nil)
}

// The certificates are validated without the lock of the broker; a channel
// that ends meanwhile is left alone.
func TestChannelBroker_RecheckUnlocked(t *testing.T) {
	cb := newChannelBroker(silentLogger(), "opc.tcp://localhost:1", nil)
	sc := uasc.NewCryptoChannel(&uasc.Config{RemoteCertificate: []byte{1}})
	w := newChannelWriter(sc, nil, silentLogger(), 0, 0)
	cb.s[1], cb.writers[sc] = sc, w
	var audited []string
	cb.recheckChannels(func([]byte) certCheck {
		cb.mu.Lock()
		defer cb.mu.Unlock()
		delete(cb.s, 1)
		return certCheck{err: errors.New("not accepted")}
	}, func(_ []byte, check certCheck) []byte {
		audited = append(audited, check.err.Error())
		return nil
	})
	require.Equal(t, []string{"not accepted"}, audited)
	require.False(t, w.refused.Load())
}
