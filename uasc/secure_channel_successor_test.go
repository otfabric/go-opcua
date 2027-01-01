// SPDX-License-Identifier: MIT

package uasc

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// answerHeld sends the response to the request reqID that the server holds,
// and returns the TokenId it was secured with.
func (p *covPair) answerHeld(t *testing.T, reqID uint32, pending <-chan error) uint32 {
	t.Helper()
	require.NoError(t, p.server.SendResponseWithContext(context.Background(), reqID, readResponse(covReadRequest(1))))
	require.NoError(t, result(t, pending))
	return p.server.activeInstanceOrNil().securityTokenID
}

// renewed has the client renew the token, and waits until the server knows the
// new one, id.
func (p *covPair) renewed(t *testing.T, id uint32) {
	t.Helper()
	require.NoError(t, p.client.Renew(context.Background()))
	require.Eventually(t, func() bool { _, tok := token(p.server); return tok == id }, covWait, time.Millisecond)
	require.Equal(t, id, p.server.SecurityTokenID())
}

// TestRenewal_ServerKeepsToken: "Servers shall use the existing SecurityToken to
// secure outgoing Messages until the SecurityToken expires or the Server
// receives a Message secured with a new SecurityToken" (Part 4 §5.6.2.1). The
// client checks that the sequence numbers go on.
func TestRenewal_ServerKeepsToken(t *testing.T) {
	for _, pol := range []covPolicy{covNone, covRSA, covAEAD} {
		t.Run(pol.name, func(t *testing.T) {
			ids := make(chan uint32, 1)
			var late atomic.Int64
			p := newCovPair(t, pol, covOpts{handle: holdRequests(ids), noOpen: true})
			p.server.time = func() time.Time { return time.Now().Add(time.Duration(late.Load())) }
			require.NoError(t, p.client.Open(context.Background()))

			// The client uses the new token: so does the server.
			first := p.asyncRead(context.Background(), 1)
			id := recv(t, ids)
			p.renewed(t, 10)
			require.EqualValues(t, 9, p.answerHeld(t, id, first))
			second := p.asyncRead(context.Background(), 1)
			require.EqualValues(t, 10, p.answerHeld(t, recv(t, ids), second))

			// The client sends nothing until the token has expired.
			third := p.asyncRead(context.Background(), 1)
			id = recv(t, ids)
			p.renewed(t, 11)
			late.Store(int64(p.server.activeInstanceOrNil().revisedLifetime))
			require.EqualValues(t, 11, p.answerHeld(t, id, third))
		})
	}
}

// TestRenewal_SuccessorExpires: the end of a token that was renewed leaves the
// channel open, also when the server sends with it still, and that of its
// successor closes it.
func TestRenewal_SuccessorExpires(t *testing.T) {
	expire := func(p *covPair, instance *channelInstance) {
		p.server.instancesMu.Lock()
		defer p.server.instancesMu.Unlock()
		instance.expiry.Stop()
		instance.revisedLifetime = time.Millisecond
		p.server.scheduleServerTokenExpiry(instance)
	}
	p := newCovPair(t, covRSA, covOpts{})
	p.renewed(t, 10)
	old := p.server.activeInstanceOrNil()
	require.EqualValues(t, 9, old.securityTokenID)
	expire(p, old)
	require.Eventually(t, func() bool { return !hasToken(p.server, 9) }, covWait, time.Millisecond)
	p.read(t, 1)
	require.EqualValues(t, 10, p.server.activeInstanceOrNil().securityTokenID)

	p.renewed(t, 11)
	p.server.instancesMu.Lock()
	next := p.server.successor
	p.server.instancesMu.Unlock()
	expire(p, next)
	p.waitSrvDone(t)
}

// A message can be sent with an instance of the caller's choice.
func TestSendMsg_Instance(t *testing.T) {
	ids := make(chan uint32, 1)
	p := newCovPair(t, covRSA, covOpts{handle: holdRequests(ids)})
	pending := p.asyncRead(context.Background(), 1)
	id := recv(t, ids)
	require.NoError(t, p.server.SendMsgWithContext(context.Background(), p.server.activeInstanceOrNil(), id, readResponse(covReadRequest(1))))
	require.NoError(t, result(t, pending))
}
