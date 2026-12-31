// SPDX-License-Identifier: MIT

package uasc

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"encoding/binary"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uacp"
	"github.com/otfabric/go-opcua/uapolicy"
	"github.com/stretchr/testify/require"
)

// issue is a request that opens a channel.
func issue(mode ua.MessageSecurityMode) *ua.OpenSecureChannelRequest {
	return &ua.OpenSecureChannelRequest{RequestType: ua.SecurityTokenRequestTypeIssue, SecurityMode: mode, RequestedLifetime: 60_000}
}

// The chunks of the message that opens a channel are from one sender.
func TestServerOPN_ChunksOfTwoSenders(t *testing.T) {
	pki, err := testpki.Get()
	require.NoError(t, err)
	stranger := pki.ECC.Server[covECC.curve] // any other key of the curve
	victim, receiver := covIdentities(t, covECC)
	for _, tt := range []struct {
		name          string
		first, second covSideOPN
	}{
		{"RSA", covSideOPN{uri: ua.SecurityPolicyURIBasic256Sha256, cert: pki.StrangerCert, key: pki.StrangerKey, remote: &pki.ServerKey.PublicKey},
			covSideOPN{uri: ua.SecurityPolicyURIBasic256Sha256, cert: pki.ClientCert, key: pki.ClientKey, remote: &pki.ServerKey.PublicKey}},
		{"ECC", covSideOPN{uri: covECC.uri, cert: stranger.Cert, key: stranger.Key, remote: receiver.key.Public()},
			covSideOPN{uri: covECC.uri, cert: victim.cert, key: victim.key, remote: receiver.key.Public()}},
		{"two policies", covSideOPN{uri: ua.SecurityPolicyURINone}, covSideOPN{uri: covECC.uri, cert: victim.cert, key: victim.key, remote: receiver.key.Public()}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pol := covRSA
			if tt.second.uri == covECC.uri {
				pol = covECC
			}
			p := newCovPair(t, pol, covOpts{noOpen: true, tweakServer: func(c *Config) {
				c.ClientCertificateValidator = func([]byte) error { t.Error("a certificate was validated"); return nil }
			}})
			for _, o := range []*covSideOPN{&tt.first, &tt.second} {
				o.req = issue(ua.MessageSecurityModeSign)
				o.mode = ua.MessageSecurityModeSign
				if o.uri == ua.SecurityPolicyURINone {
					o.mode, o.req = ua.MessageSecurityModeNone, issue(ua.MessageSecurityModeNone)
				}
			}
			_, err := p.clientConn.Write(p.sideOPN(t, tt.first, ChunkTypeIntermediate))
			require.NoError(t, err)
			_, err = p.clientConn.Write(p.sideOPN(t, tt.second, ChunkTypeFinal))
			require.NoError(t, err)
			p.waitSrvErr(t, ua.StatusBadSecurityChecksFailed)
			p.waitSrvDone(t)
			c, _ := token(p.server)
			require.Zero(t, c, "no channel was opened")
		})
	}
}

// A message that is signed only, for another receiver, opens no channel.
func TestServerOPN_OtherReceiver(t *testing.T) {
	client, receiver := covIdentities(t, covECC)
	p := newCovPair(t, covECC, covOpts{noOpen: true})
	p.sendSideOPN(t, covSideOPN{uri: covECC.uri, mode: ua.MessageSecurityModeSign, cert: client.cert, key: client.key,
		remote: receiver.key.Public(), req: issue(ua.MessageSecurityModeSign), thumbprint: make([]byte, sha1.Size)})
	msg := p.waitSrvErr(t, ua.StatusBadCertificateInvalid)
	require.Zero(t, msg.RequestID)
	c, _ := token(p.server)
	require.Zero(t, c)
}

// The mode of a channel is that of a request whose certificate was accepted.
func TestServerOPN_ModeOfARefusedRequest(t *testing.T) {
	modes := make(chan ua.MessageSecurityMode, 1)
	var p *covPair
	p = newCovPair(t, covRSA, covOpts{noOpen: true, tweakServer: func(c *Config) {
		c.ClientCertificateValidator = func([]byte) error {
			modes <- p.server.cfg.SecurityMode
			return ua.StatusBadCertificateUntrusted
		}
	}})
	require.Error(t, p.client.Open(context.Background()))
	require.Equal(t, ua.MessageSecurityModeNone, <-modes)
}

// An OPN message carries OpenSecureChannel, and nothing else does.
func TestServerOPN_OtherMessages(t *testing.T) {
	find := &ua.FindServersRequest{RequestHeader: covReqHeader(5), EndpointURL: covEndpoint}
	t.Run("another service in OPN", func(t *testing.T) {
		p := newCovPair(t, covNone, covOpts{noOpen: true, handle: func(*covPair, *MessageBody) bool {
			t.Error("the request was received")
			return true
		}})
		_, err := p.clientConn.Write(covOPNChunk(t, ua.SecurityPolicyURINone, 5, find))
		require.NoError(t, err)
		require.Zero(t, p.waitSrvErr(t, ua.StatusBadTCPMessageTypeInvalid).RequestID)
		p.waitSrvDone(t)
	})
	t.Run("OpenSecureChannel in MSG", func(t *testing.T) {
		p := newCovPair(t, covNone, covOpts{})
		channelID, tokenID := token(p.client)
		req := issue(ua.MessageSecurityModeNone)
		req.RequestHeader = covReqHeader(5)
		body, err := ua.Encode(ua.NewFourByteExpandedNodeID(0, id.OpenSecureChannelRequestEncodingDefaultBinary))
		require.NoError(t, err)
		svc, err := ua.Encode(req)
		require.NoError(t, err)
		body = append(body, svc...)
		_, err = p.clientConn.Write(covRawChunk("MSG", ChunkTypeFinal, channelID, tokenID, 1, 5, body))
		require.NoError(t, err)
		require.Zero(t, p.waitSrvErr(t, ua.StatusBadTCPMessageTypeInvalid).RequestID)
		p.waitSrvDone(t)
		_, tok := token(p.server)
		require.Equal(t, tokenID, tok, "no token was issued")
	})
	t.Run("chunks of two types", func(t *testing.T) {
		p := newCovPair(t, covNone, covOpts{})
		p.sendRaw(t, 77, ChunkTypeIntermediate, 10)
		p.sendSideOPN(t, covSideOPN{uri: ua.SecurityPolicyURINone, mode: ua.MessageSecurityModeNone, channelID: 7,
			req: &ua.OpenSecureChannelRequest{RequestType: ua.SecurityTokenRequestTypeRenew, SecurityMode: ua.MessageSecurityModeNone}})
		require.Zero(t, p.waitSrvErr(t, ua.StatusBadTCPMessageTypeInvalid).RequestID)
		p.waitSrvDone(t)
	})
}

// What the chunks of partial messages hold counts, not only their bodies.
func TestReceive_PartialChunksBounded(t *testing.T) {
	t.Run("OPN", func(t *testing.T) {
		p := newCovPair(t, covNone, covOpts{noOpen: true})
		for range maxOpenChunks + 1 {
			_, err := p.clientConn.Write(p.sideOPN(t, covSideOPN{uri: ua.SecurityPolicyURINone, mode: ua.MessageSecurityModeNone,
				req: issue(ua.MessageSecurityModeNone)}, ChunkTypeIntermediate))
			require.NoError(t, err)
		}
		p.waitSrvErr(t, ua.StatusBadTCPMessageTooLarge)
		p.waitSrvDone(t)
	})
	t.Run("empty chunks", func(t *testing.T) {
		ack := *uacp.DefaultServerACK
		ack.MaxMessageSize, ack.MaxChunkCount = 10_000, 0
		p := newCovPair(t, covNone, covOpts{serverACK: &ack})
		for range 20_000/chunkOverhead + 1 {
			p.sendRaw(t, 0x1001, ChunkTypeIntermediate, 0)
		}
		p.waitSrvErr(t, ua.StatusBadTCPMessageTooLarge)
		p.waitSrvDone(t)
		require.Zero(t, p.server.chunksTotal)
	})
	t.Run("the receive buffer is not kept", func(t *testing.T) {
		m := &MessageChunk{MessageHeader: &MessageHeader{Header: &Header{MessageType: "OPN"}, SequenceHeader: &SequenceHeader{RequestID: 3},
			AsymmetricSecurityHeader: &AsymmetricSecurityHeader{SenderCertificate: make([]byte, 60_000)}}, Data: make([]byte, 60_000)[:5]}
		kept := m.retained()
		require.Equal(t, m.Data, kept.Data)
		require.Less(t, cap(kept.Data), 60_000)
		require.Nil(t, kept.AsymmetricSecurityHeader)
		require.EqualValues(t, 3, kept.RequestID)
	})
}

// A client that renews again and again, and sends nothing else, has the server
// keep the token it sends with and the last ones only.
func TestServerRenewals_TokensBounded(t *testing.T) {
	p := newCovPair(t, covNone, covOpts{})
	for range 20 {
		require.NoError(t, p.client.Renew(context.Background()))
	}
	require.Eventually(t, func() bool { _, tok := token(p.server); return tok == 29 }, covWait, time.Millisecond)
	require.Equal(t, []uint32{9, 28, 29}, tokenIDs(p.server))
	p.read(t, 1)
	require.EqualValues(t, 29, p.server.activeInstanceOrNil().securityTokenID)
}

// Closing a server channel does not wait for a client that renews and does
// not read.
func TestServerClose_StalledRenewal(t *testing.T) {
	t.Parallel()
	p := newCovPair(t, covNone, covOpts{})
	active := p.server.activeInstanceOrNil()
	active.Lock() // as the renewal does while it writes
	blocked := make(chan error, 1)
	go func() {
		defer active.Unlock()
		b := make([]byte, 1<<20)
		for {
			if _, err := p.serverConn.Write(b); err != nil {
				blocked <- err
				return
			}
		}
	}()
	closed := make(chan struct{})
	go func() { defer close(closed); _ = p.server.Close() }()
	select {
	case <-closed:
	case <-time.After(4 * closeErrorTimeout):
		t.Fatal("Close did not return")
	}
	require.Error(t, <-blocked)
}

// stalledClient is an open client channel to a server that does not read.
func stalledClient(t *testing.T, tweak func(*Config)) *covPair {
	t.Helper()
	p := newCovPair(t, covNone, covOpts{noServe: true, noOpen: true, tweakClient: tweak})
	opened := make(chan error, 1)
	go func() { opened <- p.client.Open(context.Background()) }()
	_, err := p.serverConn.Receive()
	require.NoError(t, err)
	_, err = p.serverConn.Write(covServerOPN(t, covNone, &ua.OpenSecureChannelResponse{
		ResponseHeader: covRespHeader(ua.StatusOK),
		SecurityToken:  &ua.ChannelSecurityToken{ChannelID: 7, TokenID: 3, CreatedAt: time.Now(), RevisedLifetime: 60_000},
	}, false))
	require.NoError(t, err)
	require.NoError(t, result(t, opened))
	return p
}

// Closing a client channel does not wait for a request to a server that does
// not read.
func TestClientClose_StalledRequest(t *testing.T) {
	t.Parallel()
	p := stalledClient(t, nil)
	active := p.client.activeInstanceOrNil()
	active.Lock() // as a request does while it is sent
	blocked := make(chan error, 1)
	go func() {
		defer active.Unlock()
		b := make([]byte, 1<<20)
		for {
			if _, err := p.clientConn.Write(b); err != nil {
				blocked <- err
				return
			}
		}
	}()
	closed := make(chan struct{})
	go func() { defer close(closed); _ = p.client.Close() }()
	select {
	case <-closed:
	case <-time.After(4 * closeErrorTimeout):
		t.Fatal("Close did not return")
	}
	require.Error(t, <-blocked)
}

// A request that waits long for its response, such as Publish, does not hold up
// the others for that long when the server does not read: the connection ends.
func TestClientRequest_Stalled(t *testing.T) {
	t.Parallel()
	p := stalledClient(t, func(c *Config) { c.RequestTimeout = 500 * time.Millisecond })
	big := covReadRequest(16000)
	done := make(chan error, 1)
	go func() {
		for {
			if err := p.client.SendRequestWithTimeout(context.Background(), big, nil, time.Hour, nil); err != nil {
				done <- err
				return
			}
		}
	}()
	require.Error(t, result(t, done))
	require.Error(t, p.client.SendRequestWithTimeout(context.Background(), covReadRequest(1), nil, time.Hour, nil))
}

// An encrypted OpenSecureChannel chunk of many blocks is not decrypted.
func TestServerOPN_BlocksBounded(t *testing.T) {
	pki, err := testpki.Get()
	require.NoError(t, err)
	p := newCovPair(t, covRSA, covOpts{noOpen: true, noServe: true})
	algo, err := uapolicy.AsymmetricKeys(ua.SecurityPolicyURIBasic256Sha256, pki.ServerKey, &pki.ClientKey.PublicKey)
	require.NoError(t, err)
	inst := newChannelInstance(p.server)
	inst.algo = algo
	block, err := rsa.EncryptOAEP(sha1.New(), rand.Reader, &pki.ServerKey.PublicKey, []byte("x"), nil)
	require.NoError(t, err)
	m := &MessageChunk{MessageHeader: &MessageHeader{Header: &Header{MessageType: "OPN"}, AsymmetricSecurityHeader: &AsymmetricSecurityHeader{}}}
	decrypts := func(blocks int) {
		head := make([]byte, 12+m.AsymmetricSecurityHeader.Len())
		for range blocks {
			head = append(head, block...)
		}
		_, err = inst.verifyAndDecrypt(m, head)
		require.ErrorIs(t, err, ua.StatusBadSecurityChecksFailed)
	}
	start := time.Now()
	decrypts(maxOpenBlocks)
	most := time.Since(start)
	start = time.Now()
	decrypts(maxOpenBlocks + 1)
	require.Less(t, time.Since(start), most)
}

// The encrypted chunks of an OpenSecureChannel exchange are bounded together,
// whatever message they are of.
func TestServerOPN_BlocksOfAllChunksBounded(t *testing.T) {
	pki, err := testpki.Get()
	require.NoError(t, err)
	opn := covSideOPN{uri: covRSA.uri, mode: covRSA.mode, cert: pki.ClientCert, key: pki.ClientKey, remote: &pki.ServerKey.PublicKey, channelID: 7}
	for _, chunkType := range []byte{ChunkTypeIntermediate, ChunkTypeError} {
		t.Run("opening/"+string(chunkType), func(t *testing.T) {
			p := newCovPair(t, covRSA, covOpts{noOpen: true})
			for range maxOpenMessageBlocks / 4 {
				opn.req = issue(covRSA.mode)
				opn.req.ClientNonce = make([]byte, 1500) // seven blocks
				_, err := p.clientConn.Write(p.sideOPN(t, opn, chunkType))
				require.NoError(t, err)
			}
			p.waitSrvErr(t, ua.StatusBadSecurityChecksFailed)
		})
		t.Run("renewal/"+string(chunkType), func(t *testing.T) {
			p := newCovPair(t, covRSA, covOpts{})
			for range maxOpenMessageBlocks / 4 {
				opn.req = issue(covRSA.mode)
				opn.req.ClientNonce = make([]byte, 1500) // seven blocks
				_, err := p.clientConn.Write(p.sideOPN(t, opn, chunkType))
				require.NoError(t, err)
			}
			p.waitSrvErr(t, ua.StatusBadSecurityChecksFailed)
		})
	}
	t.Run("answered", func(t *testing.T) {
		p := newCovPair(t, covRSA, covOpts{})
		for range maxOpenMessageBlocks / 4 {
			require.NoError(t, p.client.Renew(context.Background()))
		}
		p.read(t, 1)
	})
}

// What a message would take to decode is bounded by its length; the channel
// goes on.
func TestReceive_DecodeBudget(t *testing.T) {
	p := newCovPair(t, covNone, covOpts{})
	call := &ua.CallRequest{RequestHeader: covReqHeader(5), MethodsToCall: []*ua.CallMethodRequest{{}}}
	body := covEncodeService(t, call)
	const n = 1 << 20 // null Variants
	body = binary.LittleEndian.AppendUint32(body[:len(body)-4], n)
	body = append(body, make([]byte, n)...)
	channelID, tokenID := token(p.client)
	for len(body) > 0 {
		part, typ := body[:min(len(body), 32_000)], byte(ChunkTypeIntermediate)
		if body = body[len(part):]; len(body) == 0 {
			typ = ChunkTypeFinal
		}
		_, err := p.clientConn.Write(covRawChunk("MSG", typ, channelID, tokenID, uint32(len(body)+1), 5, part))
		require.NoError(t, err)
	}
	require.EqualValues(t, 5, p.waitSrvErr(t, ua.StatusBadEncodingLimitsExceeded).RequestID)
	p.read(t, 1)
}

// The nonce of a client has the length of the security policy.
func TestServerOPN_NonceLength(t *testing.T) {
	pki, err := testpki.Get()
	require.NoError(t, err)
	for _, n := range []int{0, 31, 33} {
		p := newCovPair(t, covRSA, covOpts{noOpen: true})
		req := issue(covRSA.mode)
		req.ClientNonce = make([]byte, n)
		p.sendSideOPN(t, covSideOPN{uri: covRSA.uri, mode: covRSA.mode, cert: pki.ClientCert, key: pki.ClientKey,
			remote: &pki.ServerKey.PublicKey, channelID: 7, req: req})
		p.waitSrvErr(t, ua.StatusBadNonceInvalid)
		c, _ := token(p.server)
		require.Zero(t, c)
	}
}

// A renewal is answered for the channel that is renewed.
func TestClientRenewal_OtherChannel(t *testing.T) {
	p := stalledClient(t, nil)
	renewed := make(chan error, 1)
	go func() { renewed <- p.client.Renew(context.Background()) }()
	_, err := p.serverConn.Receive()
	require.NoError(t, err)
	_, err = p.serverConn.Write(covOPNChunk(t, covNone.uri, 2, &ua.OpenSecureChannelResponse{
		ResponseHeader: covRespHeader(ua.StatusOK),
		SecurityToken:  &ua.ChannelSecurityToken{ChannelID: 8, TokenID: 4, CreatedAt: time.Now(), RevisedLifetime: 60_000},
	}))
	require.NoError(t, err)
	require.ErrorIs(t, result(t, renewed), ua.StatusBadSecureChannelIDInvalid)
	c, tok := token(p.client)
	require.EqualValues(t, 7, c)
	require.EqualValues(t, 3, tok)
}

// A message whose first chunk has the sequence number 0 is complete.
func TestReceive_SequenceNumberZero(t *testing.T) {
	nodes := make(chan int, 1)
	p := newCovPair(t, covNone, covOpts{handle: func(_ *covPair, msg *MessageBody) bool {
		nodes <- len(msg.Request().(*ua.ReadRequest).NodesToRead)
		return true
	}})
	req := covReadRequest(3)
	req.RequestHeader = covReqHeader(5)
	body := covEncodeService(t, req)
	channelID, tokenID := token(p.client)
	for i, part := range [][]byte{body[:20], body[20:]} {
		_, err := p.clientConn.Write(covRawChunk("MSG", []byte{ChunkTypeIntermediate, ChunkTypeFinal}[i], channelID, tokenID, uint32(i), 5, part))
		require.NoError(t, err)
	}
	select {
	case n := <-nodes:
		require.Equal(t, 3, n)
	case msg := <-p.srvErrs:
		require.NoError(t, msg.Err)
	}
}

// endsAfter is a context that is done when Done has been called n times.
type endsAfter struct {
	context.Context
	n    int
	done func()
}

func (c *endsAfter) Done() <-chan struct{} {
	ch := make(chan struct{})
	if c.n--; c.n < 0 {
		if c.done != nil {
			c.done()
		}
		close(ch)
	}
	return ch
}

func (c *endsAfter) Err() error { return context.Canceled }

// A message that is cancelled after some of its chunks were sent is aborted, and
// the channel goes on.
func TestSend_CancelledBetweenChunks(t *testing.T) {
	for _, pol := range []covPolicy{covNone, covRSA, covAEAD} {
		t.Run(pol.name, func(t *testing.T) {
			ids := make(chan uint32, 4)
			p := newCovPair(t, pol, covOpts{handle: func(p *covPair, msg *MessageBody) bool {
				if len(msg.Request().(*ua.ReadRequest).NodesToRead) == 2 {
					ids <- msg.RequestID
					return true
				}
				return false
			}})
			big := covReadRequest(16000)
			require.ErrorIs(t, p.client.SendRequest(&endsAfter{Context: context.Background(), n: 1}, big, nil, nil), context.Canceled)
			require.NotZero(t, p.waitSrvErr(t, ua.StatusBadRequestInterrupted).RequestID)
			p.read(t, 1)

			pending := p.asyncRead(context.Background(), 2)
			err := p.server.SendResponseWithContext(&endsAfter{Context: context.Background(), n: 2}, recv(t, ids), readResponse(big))
			require.ErrorIs(t, err, context.Canceled)
			require.ErrorIs(t, result(t, pending), ua.StatusBadRequestInterrupted)
			p.read(t, 1)
			require.Zero(t, p.handlerCount())

			// The abort cannot be sent.
			ctx := &endsAfter{Context: context.Background(), n: 1, done: func() { _ = p.clientConn.Close() }}
			require.ErrorIs(t, p.client.SendRequest(ctx, big, nil, nil), context.Canceled)
			p.waitSrvDone(t)
		})
	}
}

// A NodeId with the flags of an ExpandedNodeId is malformed.
func TestReceive_NodeIDFlags(t *testing.T) {
	p := newCovPair(t, covNone, covOpts{})
	req := covReadRequest(1)
	req.RequestHeader = covReqHeader(5)
	body := covEncodeService(t, req)
	node, err := req.NodesToRead[0].NodeID.Encode()
	require.NoError(t, err)
	at := bytes.LastIndex(body, node)
	body[at] |= 0x40
	channelID, tokenID := token(p.client)
	_, err = p.clientConn.Write(covRawChunk("MSG", ChunkTypeFinal, channelID, tokenID, 1, 5, body))
	require.NoError(t, err)
	require.EqualValues(t, 5, p.waitSrvErr(t, errors.ErrInvalidNodeID).RequestID)
	p.read(t, 1)
}
