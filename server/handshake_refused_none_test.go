// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uacp"
)

// refusedOpen opens a connection to srv and sends an OpenSecureChannel
// request with the security policy None and an invalid SecurityMode, which
// the server refuses. The connection stays open until the test ends.
func refusedOpen(t *testing.T, srv *Server) {
	t.Helper()
	refusedOpenOf(t, srv, ua.SecurityTokenRequestTypeIssue)
}

// refusedOpenOf is refusedOpen with the RequestType typ: a Renew on a new
// connection is refused as one that opens the channel.
func refusedOpenOf(t *testing.T, srv *Server, typ ua.SecurityTokenRequestType) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := uacp.Dial(ctx, fmt.Sprintf("opc.tcp://127.0.0.1:%d", srv.Port()))
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = c.Close() })
	var b bytes.Buffer
	le := func(v any) { require.NoError(t, binary.Write(&b, binary.LittleEndian, v)) }
	le(uint32(0)) // SecureChannelId
	le(int32(len(ua.SecurityPolicyURINone)))
	b.WriteString(ua.SecurityPolicyURINone)
	le(int32(-1)) // SenderCertificate
	le(int32(-1)) // ReceiverCertificateThumbprint
	le(uint32(1)) // SequenceNumber
	le(uint32(1)) // RequestId
	typeID, err := ua.Encode(ua.NewFourByteNodeID(0, id.OpenSecureChannelRequestEncodingDefaultBinary))
	require.NoError(t, err)
	b.Write(typeID)
	body, err := ua.Encode(&ua.OpenSecureChannelRequest{
		RequestHeader:         &ua.RequestHeader{Timestamp: time.Now(), TimeoutHint: 5000},
		ClientProtocolVersion: c.Version(),
		RequestType:           typ,
		SecurityMode:          ua.MessageSecurityMode(99),
		RequestedLifetime:     60000,
	})
	require.NoError(t, err)
	b.Write(body)
	msg := binary.LittleEndian.AppendUint32([]byte("OPNF"), uint32(8+b.Len()))
	_, err = c.Write(append(msg, b.Bytes()...))
	require.NoError(t, err)
}

// waitArmedWithin is waitArmed that fails the test after a while.
func (c *armedClock) waitArmedWithin(t *testing.T, d time.Duration, what string) {
	t.Helper()
	timeout := time.After(10 * time.Second)
	for {
		select {
		case got := <-c.armed:
			if got == d {
				return
			}
		case <-timeout:
			t.Fatal(what)
		}
	}
}

// TestHandshakeRate_RefusedOpenNone: an OpenSecureChannel request with the
// security policy None that is refused takes a token of WithHandshakeRate
// before it is audited, as one with asymmetric work does: a peer cannot have
// refusals audited faster than the rate. One that finds no token in time is
// counted as LimitHandshakeRefused and not audited. A channel that opens with
// None takes no token.
func TestHandshakeRate_RefusedOpenNone(t *testing.T) {
	srv, clk, r := pacedServer(t, WithHandshakeRate(10, 2), InsecureNoSecurity()) // no reserve
	_, audits := auditHistory(t, srv)
	opens := 0
	audited := func(n int) {
		t.Helper()
		require.Eventually(t, func() bool {
			opens += len(audits(id.AuditOpenSecureChannelEventType))
			return opens == n
		}, 10*time.Second, time.Millisecond, "%d refusals audited", n)
	}

	// The burst: audited at once.
	refusedOpen(t, srv)
	refusedOpen(t, srv)
	audited(2)

	// The next waits for the token of 100 ms.
	refusedOpen(t, srv)
	clk.waitArmedWithin(t, handshakeWait, "the refusal does not wait for a token")
	require.Zero(t, len(audits(id.AuditOpenSecureChannelEventType)), "audited before its token")
	clk.Advance(100 * time.Millisecond)
	audited(3)
	requireLimit(t, srv, r, LimitHandshakeDelayed, transportTCP, 1)

	// Far in debt: the next waits in vain, and is counted.
	for range 200 {
		srv.handshakes.take()
	}
	refusedOpen(t, srv)
	clk.waitArmedWithin(t, handshakeWait, "the refusal does not wait for a token")
	clk.Advance(handshakeWait)
	require.Eventually(t, func() bool { return srv.ResourceUsage().Rejected[LimitHandshakeRefused] == 1 }, 10*time.Second, time.Millisecond)
	requireLimit(t, srv, r, LimitHandshakeRefused, transportTCP, 1)
	require.Zero(t, len(audits(id.AuditOpenSecureChannelEventType)), "not audited")

	// Control: a channel that opens with None takes no token, in debt too.
	c, err := opcua.NewClient(fmt.Sprintf("opc.tcp://127.0.0.1:%d", srv.Port()), opcua.InsecureNoSecurity(), opcua.AutoReconnect(false))
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = c.Close(context.Background()) })
	require.NoError(t, c.Connect(context.Background()))
}

// TestHandshakeRate_RefusedOpenNoneRenew: the RequestType that a refused
// request claims does not exempt it. A Renew on a new connection, which has
// no channel to renew and took no token, waits for its token before it is
// audited, as an Issue does.
func TestHandshakeRate_RefusedOpenNoneRenew(t *testing.T) {
	srv, clk, r := pacedServer(t, WithHandshakeRate(10, 2), InsecureNoSecurity()) // no reserve
	_, audits := auditHistory(t, srv)
	for range 200 {
		srv.handshakes.take()
	}
	refusedOpenOf(t, srv, ua.SecurityTokenRequestTypeRenew)
	clk.waitArmedWithin(t, handshakeWait, "a refusal that claims to renew does not wait for a token")
	require.Zero(t, len(audits(id.AuditOpenSecureChannelEventType)), "audited before its token")
	clk.Advance(handshakeWait)
	require.Eventually(t, func() bool { return srv.ResourceUsage().Rejected[LimitHandshakeRefused] == 1 }, 10*time.Second, time.Millisecond)
	requireLimit(t, srv, r, LimitHandshakeRefused, transportTCP, 1)
	require.Zero(t, len(audits(id.AuditOpenSecureChannelEventType)), "not audited")
}

// TestHandshakeRate_RefusedOpenSecured: a refused OpenSecureChannel request
// with security took its token before its asymmetric work and takes no
// second one for its refusal. Of a burst of two, the refusal of an untrusted
// client certificate leaves one, which a refusal with None then takes: both
// are audited without waiting.
func TestHandshakeRate_RefusedOpenSecured(t *testing.T) {
	srv, clk, _ := pacedServer(t, WithHandshakeRate(10, 2), InsecureNoSecurity()) // no reserve
	_, audits := auditHistory(t, srv)
	pki, err := testpki.Get()
	require.NoError(t, err)
	var ep *ua.EndpointDescription
	for _, e := range srv.Endpoints() {
		if e.SecurityPolicyURI == ua.SecurityPolicyURIBasic256Sha256 {
			ep = e
		}
	}
	require.NotNil(t, ep)
	c, err := opcua.NewClient(ep.EndpointURL, opcua.AutoReconnect(false), opcua.AuthAnonymous(),
		opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous),
		opcua.Certificate(pki.StrangerCert), opcua.PrivateKey(pki.StrangerKey), opcua.TrustedCertificates(pki.ServerCertX509))
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = c.Close(context.Background()) })
	require.Error(t, c.Connect(context.Background()), "an untrusted client certificate")

	refusedOpen(t, srv)
	opens := 0
	require.Eventually(t, func() bool {
		opens += len(audits(id.AuditOpenSecureChannelEventType))
		return opens == 2
	}, 10*time.Second, time.Millisecond, "both refusals audited without a wait")
	select {
	case d := <-clk.armed:
		t.Fatalf("a refusal waited for a token (%v)", d)
	default:
	}
}

// stallingSink is an EventHistoryProvider of the application that holds the
// audit events of refused OpenSecureChannel requests until release is
// closed: a slow store.
type stallingSink struct {
	*Historian
	in      atomic.Int32
	release chan struct{}
}

func (s *stallingSink) RecordEvent(notifier *ua.NodeID, ev *HistoricalEvent) {
	if et := ev.EventType(); et != nil && et.IntID() == id.AuditOpenSecureChannelEventType {
		if ok, _ := ev.field("Status").(bool); !ok {
			s.in.Add(1)
			<-s.release
		}
	}
	s.Historian.RecordEvent(notifier, ev)
}

// TestRefusedOpen_SlowSink: refused OpenSecureChannel requests do not pile
// up in an audit sink that does not keep up. At most maxRefusalsReported of
// them are in the sink at a time; one more is counted as
// LimitHandshakeRefused and not audited, while a channel that opens is
// audited meanwhile. When the sink catches up, the ones it held are recorded.
func TestRefusedOpen_SlowSink(t *testing.T) {
	srv, _, r := pacedServer(t, WithHandshakeRate(1e6, 1e6), InsecureNoSecurity()) // tokens to spare
	serverObj := ua.NewNumericNodeID(0, id.Server)
	sink := &stallingSink{Historian: NewHistorian(), release: make(chan struct{})}
	sink.EnableEvents(serverObj, 1000)
	srv.SetAuditing(true)
	srv.SetHistorian(sink)
	require.NoError(t, srv.EnableEventHistory(serverObj, EventHistoryOptions{}))
	var once sync.Once
	release := func() { once.Do(func() { close(sink.release) }) }
	cleanup.Register(t, release)

	for range maxRefusalsReported {
		refusedOpen(t, srv)
	}
	require.Eventually(t, func() bool { return sink.in.Load() == maxRefusalsReported }, 10*time.Second, time.Millisecond)

	const more = 5
	for range more {
		refusedOpen(t, srv)
	}
	require.Eventually(t, func() bool { return srv.ResourceUsage().Rejected[LimitHandshakeRefused] == more }, 10*time.Second, time.Millisecond,
		"refusals beyond the bound are counted")
	requireLimit(t, srv, r, LimitHandshakeRefused, transportTCP, more)
	require.EqualValues(t, maxRefusalsReported, sink.in.Load(), "refusals beyond the bound in the sink")

	// Control: a channel that opens is audited while the sink holds the
	// refusals.
	c, err := opcua.NewClient(fmt.Sprintf("opc.tcp://127.0.0.1:%d", srv.Port()), opcua.InsecureNoSecurity(), opcua.AutoReconnect(false))
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = c.Close(context.Background()) })
	require.NoError(t, c.Connect(context.Background()))
	opened := func() (ok, refused int) {
		evs, _, _ := sink.ReadEvents(serverObj, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), 0, nil, nil)
		for _, ev := range evs {
			if et := ev.EventType(); et != nil && et.IntID() == id.AuditOpenSecureChannelEventType {
				if good, _ := ev.field("Status").(bool); good {
					ok++
				} else {
					refused++
				}
			}
		}
		return ok, refused
	}
	ok, refused := opened()
	require.Positive(t, ok, "the channel that opened is audited")
	require.Zero(t, refused)

	release()
	require.Eventually(t, func() bool { _, refused := opened(); return refused == maxRefusalsReported }, 10*time.Second, time.Millisecond)
	require.Eventually(t, func() bool { return srv.cb.reporting.Load() == 0 }, 10*time.Second, time.Millisecond)
}

// TestRefusedUnpaced: what the channel broker paces.
func TestRefusedUnpaced(t *testing.T) {
	paced := 0
	cb := &channelBroker{paceRefused: func(context.Context, net.Addr, string) bool { paced++; return false }}
	issue := &ua.OpenSecureChannelRequest{RequestType: ua.SecurityTokenRequestTypeIssue}
	renew := &ua.OpenSecureChannelRequest{RequestType: ua.SecurityTokenRequestTypeRenew}
	ctx := context.Background()
	require.False(t, cb.refusedUnpaced(ctx, nil, nil, nil), "no request")
	require.Zero(t, paced)
	require.True(t, cb.refusedUnpaced(ctx, nil, nil, issue))
	require.True(t, cb.refusedUnpaced(ctx, nil, nil, renew), "the RequestType a request claims")
	require.Equal(t, 2, paced)
	require.False(t, (&channelBroker{}).refusedUnpaced(ctx, nil, nil, issue), "no pacing")
}

// TestReportRefusal: at most maxRefusalsReported refusals are reported at a
// time; the others are counted.
func TestReportRefusal(t *testing.T) {
	r := &limitRecorder{}
	cb := &channelBroker{logger: silentLogger(), limits: newLimitCounters(r, silentLogger())}
	ctx := context.Background()
	for range maxRefusalsReported {
		require.True(t, cb.reportRefusal(ctx, nil))
	}
	require.False(t, cb.reportRefusal(ctx, nil))
	require.EqualValues(t, maxRefusalsReported, cb.reporting.Load())
	require.EqualValues(t, 1, cb.limits.counts()[LimitHandshakeRefused])
	cb.reporting.Add(-1)
	require.True(t, cb.reportRefusal(ctx, nil))
}

// TestPaceRefusedOpen_NoRate: without a handshake rate every refusal is
// audited.
func TestPaceRefusedOpen_NoRate(t *testing.T) {
	s := newTestServer()
	s.handshakes = nil
	require.True(t, s.paceRefusedOpen(context.Background(), nil, transportTCP))
}
