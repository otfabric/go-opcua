// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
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
	"github.com/otfabric/go-opcua/uasc"
)

// The requests a client makes before it authenticated, audited and reported
// to the SessionObserver within WithUnauthenticatedAuditRate; the event
// history and the SessionObserver off the goroutines of the protocol.

// budgetServer is a server with Basic256Sha256 and the options opts, that
// keeps the audit events of its Server object (1000) and whose budget of
// WithUnauthenticatedAuditRate stays in one second: the tests do not depend
// on how fast the requests come.
func budgetServer(t *testing.T, opts ...Option) (*Server, func(typ uint32) []*HistoricalEvent, *limitRecorder) {
	t.Helper()
	srv, _, r := pacedServer(t, opts...)
	t0 := time.Now()
	srv.unauthBudget().setClock(func() time.Time { return t0 })
	_, audits := auditHistory(t, srv)
	return srv, audits, r
}

// refusedOpenOf opens a connection to srv and sends an OpenSecureChannel
// request with the security policy None, the RequestType typ and an invalid
// SecurityMode, which the server refuses. The connection stays open until
// the test ends.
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

// refusedSecureOpen connects to srv with Basic256Sha256 and a client
// certificate that the server does not trust: its OpenSecureChannel is
// refused.
func refusedSecureOpen(t *testing.T, srv *Server) {
	t.Helper()
	pki, err := testpki.Get()
	require.NoError(t, err)
	ep := endpointOf(t, srv, ua.SecurityPolicyURIBasic256Sha256)
	c, err := opcua.NewClient(ep.EndpointURL, opcua.AutoReconnect(false), opcua.AuthAnonymous(),
		opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous),
		opcua.Certificate(pki.StrangerCert), opcua.PrivateKey(pki.StrangerKey), opcua.TrustedCertificates(pki.ServerCertX509))
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = c.Close(context.Background()) })
	require.Error(t, c.Connect(context.Background()), "an untrusted client certificate")
}

// securedClient connects a client to srv with Basic256Sha256 and a trusted
// client certificate.
func securedClient(t *testing.T, srv *Server) *opcua.Client {
	t.Helper()
	pki, err := testpki.Get()
	require.NoError(t, err)
	ep := endpointOf(t, srv, ua.SecurityPolicyURIBasic256Sha256)
	c, err := opcua.NewClient(ep.EndpointURL, opcua.AutoReconnect(false), opcua.AuthAnonymous(),
		opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous),
		opcua.Certificate(pki.ClientCert), opcua.PrivateKey(pki.ClientKey), opcua.TrustedCertificates(pki.ServerCertX509))
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = c.Close(context.Background()) })
	require.NoError(t, c.Connect(context.Background()))
	return c
}

// endpointOf returns the endpoint of srv with policy.
func endpointOf(t *testing.T, srv *Server, policy string) *ua.EndpointDescription {
	t.Helper()
	for _, e := range srv.Endpoints() {
		if e.SecurityPolicyURI == policy {
			return e
		}
	}
	t.Fatalf("no endpoint with %s", policy)
	return nil
}

// noneChannel opens a secure channel with the security policy None to srv.
func noneChannel(t *testing.T, srv *Server) *uasc.SecureChannel {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	endpoint := fmt.Sprintf("opc.tcp://127.0.0.1:%d", srv.Port())
	conn, err := uacp.Dial(ctx, endpoint)
	require.NoError(t, err)
	sc, err := uasc.NewSecureChannel(endpoint, conn, &uasc.Config{
		SecurityPolicyURI: ua.SecurityPolicyURINone, SecurityMode: ua.MessageSecurityModeNone,
		Lifetime: 60000, RequestTimeout: 5 * time.Second, Logger: silentLogger().Slog(),
	}, make(chan error, 1))
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = sc.Close() })
	require.NoError(t, sc.Open(ctx))
	return sc
}

// refusals sends the requests of next on sc until the channel ends, and
// returns how many were sent: each is refused, the last because the channel
// was closed.
func refusals(t *testing.T, sc *uasc.SecureChannel, next func() ua.Request, token *ua.NodeID) int {
	t.Helper()
	for sent := 1; sent <= 50; sent++ {
		_, err := call(sc, next(), token)
		var st ua.StatusCode
		if !errors.As(err, &st) {
			return sent
		}
		require.True(t, isBad(st), "refused")
	}
	return 51
}

// call sends req on sc and returns its ServiceResult, or the error.
func call(sc *uasc.SecureChannel, req ua.Request, token *ua.NodeID) (ua.Response, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var resp ua.Response
	err := sc.SendRequest(ctx, req, token, func(r ua.Response) error {
		resp = r
		return nil
	})
	return resp, err
}

// createSessionRequest is a CreateSession request of a client.
func createSessionRequest(srv *Server) *ua.CreateSessionRequest {
	return &ua.CreateSessionRequest{
		RequestHeader:           &ua.RequestHeader{Timestamp: time.Now(), TimeoutHint: 5000},
		ClientDescription:       &ua.ApplicationDescription{ApplicationURI: "urn:client", ApplicationType: ua.ApplicationTypeClient},
		EndpointURL:             fmt.Sprintf("opc.tcp://127.0.0.1:%d", srv.Port()),
		SessionName:             "s",
		ClientNonce:             make([]byte, 32),
		RequestedSessionTimeout: 60000,
	}
}

// audited returns the audit events of typ of the function audits until
// their Status is good or not as ok, n of them, or fails the test.
func countStatus(evs []*HistoricalEvent, ok bool) int {
	n := 0
	for _, ev := range evs {
		if good, _ := ev.field("Status").(bool); good == ok {
			n++
		}
	}
	return n
}

// summaries returns the summary audit events among evs by AggregatedKind.
func summaries(evs []*HistoricalEvent) map[string]uint64 {
	out := map[string]uint64{}
	for _, ev := range evs {
		if kind, ok := ev.field("AggregatedKind").(string); ok {
			n, _ := ev.field("AggregatedCount").(uint64)
			out[kind] += n
		}
	}
	return out
}

// rejectedNow is ResourceUsage().Rejected[kind] of srv once the counts settled.
func rejectedNow(srv *Server, kind LimitKind) uint64 {
	return srv.ResourceUsage().Rejected[kind]
}

// TestAuditBudget_RefusedOpenNone: refused OpenSecureChannel requests with the
// security policy None, as Issue and as a Renew on a new connection, are
// audited one by one up to the share of their source; the others are counted
// and in a summary audit event whose count is theirs: none is lost.
func TestAuditBudget_RefusedOpenNone(t *testing.T) {
	for _, typ := range []ua.SecurityTokenRequestType{ua.SecurityTokenRequestTypeIssue, ua.SecurityTokenRequestTypeRenew} {
		t.Run(typ.String(), func(t *testing.T) {
			const n, share = 20, 2
			srv, audits, _ := budgetServer(t, WithUnauthenticatedAuditRate(8, share))
			for range n {
				refusedOpenOf(t, srv, typ)
			}
			var refused []*HistoricalEvent
			require.Eventually(t, func() bool {
				settle(srv)
				refused = append(refused, audits(id.AuditOpenSecureChannelEventType)...)
				return uint64(countStatus(refused, false))+rejectedNow(srv, LimitAuditAggregated) == n
			}, 30*time.Second, 10*time.Millisecond, "every refusal is audited or counted")
			require.Equal(t, share, countStatus(refused, false), "audited one by one")
			require.EqualValues(t, n-share, rejectedNow(srv, LimitAuditAggregated))

			srv.reportAuditSummaries()
			settle(srv)
			sums := audits(id.AuditSecurityEventType)
			require.Equal(t, map[string]uint64{"OpenSecureChannel refused": n - share}, summaries(sums))
			require.Len(t, sums, 1)
			require.Equal(t, "127.0.0.1", sums[0].field("AggregatedSource"))
			require.Equal(t, false, sums[0].field("Status"))
		})
	}
}

// TestAuditBudget_RefusedOpenSecured: refused OpenSecureChannel requests with
// Basic256Sha256 (a client certificate that is not trusted) are within the
// same budget, with the audit events of their certificates.
func TestAuditBudget_RefusedOpenSecured(t *testing.T) {
	const n, share = 6, 2
	srv, audits, _ := budgetServer(t, WithUnauthenticatedAuditRate(8, share))
	for range n {
		refusedSecureOpen(t, srv)
	}
	var refused, untrusted []*HistoricalEvent
	require.Eventually(t, func() bool {
		settle(srv)
		refused = append(refused, audits(id.AuditOpenSecureChannelEventType)...)
		untrusted = append(untrusted, audits(id.AuditCertificateUntrustedEventType)...)
		return uint64(countStatus(refused, false))+rejectedNow(srv, LimitAuditAggregated) == n
	}, 30*time.Second, 10*time.Millisecond)
	require.Equal(t, share, countStatus(refused, false))
	require.Len(t, untrusted, share, "the certificate audit of a refusal audited one by one")
	srv.reportAuditSummaries()
	settle(srv)
	require.Equal(t, map[string]uint64{"OpenSecureChannel refused": n - share}, summaries(audits(id.AuditSecurityEventType)))
}

// TestAuditBudget_NoneChannelsWithoutNoneEndpoint: channels with the security
// policy None open on a server that offers no None endpoint (for
// GetEndpoints). Within the share of a source each is audited, and its end;
// beyond it the channel is closed after its response, and it and its end are
// in a summary.
func TestAuditBudget_NoneChannelsWithoutNoneEndpoint(t *testing.T) {
	const n, share = 8, 2
	srv, audits, _ := budgetServer(t, WithUnauthenticatedAuditRate(8, share))
	for range n {
		sc := noneChannel(t, srv)
		// The channel works, or was closed for the budget.
		_, _ = call(sc, &ua.GetEndpointsRequest{RequestHeader: &ua.RequestHeader{Timestamp: time.Now(), TimeoutHint: 5000}}, nil)
		_ = sc.Close()
	}
	var opens, closes []*HistoricalEvent
	require.Eventually(t, func() bool {
		settle(srv)
		opens = append(opens, audits(id.AuditOpenSecureChannelEventType)...)
		closes = append(closes, audits(id.AuditChannelEventType)...)
		return uint64(countStatus(opens, true))+rejectedNow(srv, LimitAuditAggregated) == n && len(closes) == countStatus(opens, true)
	}, 30*time.Second, 10*time.Millisecond)
	require.Equal(t, share, countStatus(opens, true), "opens audited one by one")
	require.Len(t, closes, share, "ends audited one by one")
	require.EqualValues(t, n-share, rejectedNow(srv, LimitUnauthenticatedRefused), "channels closed for the budget")
	srv.reportAuditSummaries()
	settle(srv)
	require.Equal(t, map[string]uint64{"OpenSecureChannel None": n - share}, summaries(audits(id.AuditSecurityEventType)))
}

// TestAuditBudget_RefusedCreateSessionsOneChannel: a client that sends
// CreateSession requests on a channel with None to a server that offers no
// None endpoint has 4 of them refused; then the server closes the channel.
// They are audited within the share of the source.
func TestAuditBudget_RefusedCreateSessionsOneChannel(t *testing.T) {
	const share = 2
	srv, audits, _ := budgetServer(t, WithUnauthenticatedAuditRate(8, share))
	sc := noneChannel(t, srv)
	sent := refusals(t, sc, func() ua.Request { return createSessionRequest(srv) }, nil)
	require.Equal(t, maxUnauthenticatedSessionRefusals, sent, "the channel is closed at the last refusal it may have")
	var refused []*HistoricalEvent
	require.Eventually(t, func() bool {
		settle(srv)
		refused = append(refused, audits(id.AuditCreateSessionEventType)...)
		return uint64(len(refused))+rejectedNow(srv, LimitAuditAggregated) == uint64(sent)
	}, 30*time.Second, 10*time.Millisecond)
	// The channel took a place of the share.
	require.Len(t, refused, share-1)
	srv.reportAuditSummaries()
	settle(srv)
	require.Equal(t, map[string]uint64{"Session on a None channel": uint64(sent - share + 1)}, summaries(audits(id.AuditSecurityEventType)))
}

// TestAuditBudget_RefusedActivateSessionsNoneChannel: the refused
// ActivateSession requests of a session that was never activated, on a
// channel with None, are audited within the share of the source, and the
// channel is closed after 4 refusals.
func TestAuditBudget_RefusedActivateSessionsNoneChannel(t *testing.T) {
	const share = 4
	srv, audits, _ := budgetServer(t, InsecureNoSecurity(), EnableAuthMode(ua.UserTokenTypeUserName),
		WithUnauthenticatedAuditRate(8, share), WithUsernameValidator(func(string, string) error { return ua.StatusBadUserAccessDenied }))
	sc := noneChannel(t, srv)
	resp, err := call(sc, createSessionRequest(srv), nil)
	require.NoError(t, err)
	cs := resp.(*ua.CreateSessionResponse)
	require.False(t, isBad(cs.ResponseHeader.ServiceResult))
	sent := refusals(t, sc, func() ua.Request {
		return &ua.ActivateSessionRequest{
			RequestHeader:     &ua.RequestHeader{Timestamp: time.Now(), TimeoutHint: 5000, AuthenticationToken: cs.AuthenticationToken},
			UserIdentityToken: ua.NewExtensionObject(&ua.UserNameIdentityToken{PolicyID: "username", UserName: "u", Password: []byte("p")}),
		}
	}, cs.AuthenticationToken)
	require.Equal(t, maxUnauthenticatedSessionRefusals, sent)
	var refused []*HistoricalEvent
	require.Eventually(t, func() bool {
		settle(srv)
		refused = append(refused, audits(id.AuditActivateSessionEventType)...)
		return uint64(len(refused))+rejectedNow(srv, LimitAuditAggregated) == uint64(sent)
	}, 30*time.Second, 10*time.Millisecond)
	// The channel and the CreateSession took places of the share.
	require.Len(t, refused, share-2)
}

// slowSink is an EventHistoryProvider of the application that takes 200 ms
// for each event, a remote store, until it is made fast.
type slowSink struct {
	*Historian
	calls atomic.Int32
	fast  atomic.Bool
}

func (s *slowSink) RecordEvent(notifier *ua.NodeID, ev *HistoricalEvent) {
	s.calls.Add(1)
	if !s.fast.Load() {
		<-time.After(200 * time.Millisecond)
	}
	s.Historian.RecordEvent(notifier, ev)
}

// TestAuditBudget_SlowSinkOtherClients: with an event history that takes
// 200 ms for each event, refused CreateSession requests of one client on a
// channel with None do not delay the Read of another client, nor a new
// connection and session.
func TestAuditBudget_SlowSinkOtherClients(t *testing.T) {
	srv, _, _ := pacedServer(t)
	serverObj := ua.NewNumericNodeID(0, id.Server)
	sink := &slowSink{Historian: NewHistorian()}
	sink.EnableEvents(serverObj, 1000)
	srv.SetAuditing(true)
	srv.SetHistorian(sink)
	require.NoError(t, srv.EnableEventHistory(serverObj, EventHistoryOptions{}))
	other := securedClient(t, srv)

	// CreateSession requests on channels with None, which the server offers
	// no endpoint for: refused, and audited.
	var wg sync.WaitGroup
	for range 5 {
		sc := noneChannel(t, srv)
		wg.Go(func() {
			for range 4 {
				if _, err := call(sc, createSessionRequest(srv), nil); !errors.As(err, new(ua.StatusCode)) {
					return
				}
			}
		})
	}
	require.Eventually(t, func() bool { return sink.calls.Load() > 1 }, 30*time.Second, time.Millisecond)

	const bound = time.Second
	start := time.Now()
	_, err := other.Node(ua.NewNumericNodeID(0, id.ServerServerStatusState)).Value(context.Background())
	require.NoError(t, err)
	require.Less(t, time.Since(start), bound, "the Read of another client")

	start = time.Now()
	securedClient(t, srv)
	require.Less(t, time.Since(start), bound, "a new connection and session")
	sink.fast.Store(true) // the rest of the queue goes quickly
	wg.Wait()
}

// gateSink is an EventHistoryProvider of the application that blocks until
// release is closed.
type gateSink struct {
	*Historian
	in      atomic.Int32
	release chan struct{}
}

func (s *gateSink) RecordEvent(notifier *ua.NodeID, ev *HistoricalEvent) {
	s.in.Add(1)
	<-s.release
	s.Historian.RecordEvent(notifier, ev)
}

// TestAuditBudget_BlockedSinkGoroutines: an event history that does not
// return holds no goroutine of a connection: the goroutines of the server stay
// few while refused OpenSecureChannel requests arrive, and the refused
// connections end.
func TestAuditBudget_BlockedSinkGoroutines(t *testing.T) {
	srv, _, _ := pacedServer(t, InsecureNoSecurity())
	serverObj := ua.NewNumericNodeID(0, id.Server)
	sink := &gateSink{Historian: NewHistorian(), release: make(chan struct{})}
	sink.EnableEvents(serverObj, 1000)
	srv.SetAuditing(true)
	srv.SetHistorian(sink)
	require.NoError(t, srv.EnableEventHistory(serverObj, EventHistoryOptions{}))
	var once sync.Once
	release := func() { once.Do(func() { close(sink.release) }) }
	cleanup.Register(t, release)

	refusedOpenOf(t, srv, ua.SecurityTokenRequestTypeIssue)
	require.Eventually(t, func() bool { return sink.in.Load() == 1 }, 30*time.Second, time.Millisecond)
	before := runtime.NumGoroutine()
	const n = 100
	for range n {
		refusedOpenOf(t, srv, ua.SecurityTokenRequestTypeIssue)
	}
	// Every refusal is answered and its connection closed by the server.
	require.Eventually(t, func() bool { return srv.cb.channelCount() == 0 }, 30*time.Second, 10*time.Millisecond,
		"the refused connections end")
	require.Less(t, runtime.NumGoroutine()-before, n/4, "goroutines while the event history does not return")
	require.EqualValues(t, 1, sink.in.Load(), "one call of the event history at a time")
	release()
}

// blockingObserver is a SessionObserver whose OnRejected blocks until
// release is closed.
type blockingObserver struct {
	BaseSessionObserver
	in      atomic.Int32
	release chan struct{}
}

func (o *blockingObserver) OnRejected(Rejection) {
	o.in.Add(1)
	<-o.release
}

// TestRejectionObserver_OffDispatcher: a SessionObserver whose OnRejected does
// not return delays no request of another client: the refusals of
// CreateSession on the request dispatcher are reported on a goroutine of
// their own. At most 64 wait; the others are counted.
func TestRejectionObserver_OffDispatcher(t *testing.T) {
	t.Parallel()
	o := &blockingObserver{release: make(chan struct{})}
	srv, _, _ := pacedServer(t, WithSessionObserver(o))
	var once sync.Once
	release := func() { once.Do(func() { close(o.release) }) }
	cleanup.Register(t, release)
	other := securedClient(t, srv)

	// A CreateSession on a channel with None, which the server offers no
	// endpoint for, is refused on the dispatcher.
	sc := noneChannel(t, srv)
	_, err := call(sc, createSessionRequest(srv), nil)
	require.ErrorIs(t, err, ua.StatusBadSecurityPolicyRejected)
	require.Eventually(t, func() bool { return o.in.Load() == 1 }, 30*time.Second, time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = other.Node(ua.NewNumericNodeID(0, id.ServerServerStatusState)).Value(ctx)
	require.NoError(t, err, "the Read of another client while OnRejected does not return")

	// Direct reports: 64 wait, the others are counted.
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 100 {
			srv.observeRejected(Rejection{Service: RejectedCreateSession})
		}
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("observeRejected waits for OnRejected")
	}
	require.Eventually(t, func() bool { return rejectedNow(srv, LimitRejectionNotReported) == 100-64 }, 5*time.Second, time.Millisecond, "%d", rejectedNow(srv, LimitRejectionNotReported))
	release()
}

// TestAuditBudget_GenuineAuditsKept: under refused OpenSecureChannel requests,
// the audit events of the channel and session of a client
// that authenticated stay in a small Historian, and in the full event queue of
// a monitored item.
func TestAuditBudget_GenuineAuditsKept(t *testing.T) {
	s := newTestServer()
	s.SetAuditing(true)
	h := NewHistorian()
	serverObj := ua.NewNumericNodeID(0, id.Server)
	h.EnableEvents(serverObj, 40)
	s.SetHistorian(h)
	require.NoError(t, s.EnableEventHistory(serverObj, EventHistoryOptions{}))
	t0 := time.Now()
	s.unauthBudget().setClock(func() time.Time { return t0 })

	sub := NewSubscription()
	sub.srv = s.SubscriptionService
	sub.ID = 9
	sub.Session = s.sb.NewSession()
	sub.Session.setRoles(adminRoles())
	item := &MonitoredItem{ID: 9, Sub: sub, Mode: ua.MonitoringModeReporting, evQueueSize: 4, evDiscardOldest: true,
		Req: &ua.MonitoredItemCreateRequest{ItemToMonitor: &ua.ReadValueID{NodeID: serverObj}, RequestedParameters: &ua.MonitoringParameters{}}}
	s.MonitoredItemService.Mu.Lock()
	s.MonitoredItemService.Nodes[serverObj.String()] = append(s.MonitoredItemService.Nodes[serverObj.String()], item)
	s.MonitoredItemService.Mu.Unlock()
	s.eventItems.register(9, &EventMonitoredItem{SelectClauses: ua.NewEventFilter().Select("EventId").Build().SelectClauses})

	secured := uasc.NewCryptoChannel(&uasc.Config{SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256, SecurityMode: ua.MessageSecurityModeSignAndEncrypt})
	s.channelOpened(secured, 1, &ua.OpenSecureChannelRequest{RequestType: ua.SecurityTokenRequestTypeIssue, SecurityMode: ua.MessageSecurityModeSignAndEncrypt}, ua.StatusOK, certCheck{})
	genuine := map[string]bool{}
	settle(s)
	evs, _, _ := h.ReadEvents(serverObj, t0.Add(-time.Hour), time.Now().Add(time.Hour), 0, nil, nil)
	require.Len(t, evs, 1)
	genuine[string(evs[0].EventID())] = true

	// 400 refusals of clients without an address, one source.
	none := uasc.NewCryptoChannel(&uasc.Config{SecurityPolicyURI: ua.SecurityPolicyURINone, SecurityMode: ua.MessageSecurityModeNone})
	for i := range 400 {
		s.channelOpened(none, uint32(100+i), &ua.OpenSecureChannelRequest{RequestType: ua.SecurityTokenRequestTypeIssue, SecurityMode: 99}, ua.StatusBadSecurityModeRejected, certCheck{})
	}
	settle(s)
	evs, _, _ = h.ReadEvents(serverObj, t0.Add(-time.Hour), time.Now().Add(time.Hour), 0, nil, nil)
	kept := 0
	for _, ev := range evs {
		if genuine[string(ev.EventID())] {
			kept++
		}
	}
	require.Equal(t, 1, kept, "the audit event of the secured channel is kept in the history")

	sub.evMu.Lock()
	queued := 0
	for _, e := range item.events {
		if !e.overflow && e.ef != nil && len(e.ef.EventFields) > 0 && genuine[string(e.ef.EventFields[0].Value().([]byte))] {
			queued++
		}
	}
	sub.evMu.Unlock()
	require.Equal(t, 1, queued, "the audit event of the secured channel stays in the queue of the monitored item")
}

// sessionBlockingObserver does not return from OnSessionActivated until
// released, and records the activations and the rejections it is told.
type sessionBlockingObserver struct {
	BaseSessionObserver
	in        atomic.Int32
	activated atomic.Int32
	rejected  atomic.Int32
	release   chan struct{}
}

func (o *sessionBlockingObserver) OnSessionActivated(SessionInfo) {
	if o.in.Add(1) == 1 {
		<-o.release
	}
	o.activated.Add(1)
}

func (o *sessionBlockingObserver) OnRejected(Rejection) { o.rejected.Add(1) }

// TestSessionObserver_OffRequests: a SessionObserver whose OnSessionActivated
// does not return delays no session: another client connects, activates and
// reads meanwhile. The reports of sessions and connections wait in a share of
// their own, 64 at most, and those that do not fit are counted; the
// rejections have their own share.
func TestSessionObserver_OffRequests(t *testing.T) {
	t.Parallel()
	o := &sessionBlockingObserver{release: make(chan struct{})}
	srv, _, _ := pacedServer(t, WithSessionObserver(o))
	var once sync.Once
	release := func() { once.Do(func() { close(o.release) }) }
	cleanup.Register(t, release)
	first := securedClient(t, srv)
	require.Eventually(t, func() bool { return o.in.Load() == 1 }, 30*time.Second, time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	second := securedClient(t, srv)
	_, err := second.Node(ua.NewNumericNodeID(0, id.ServerServerStatusState)).Value(ctx)
	require.NoError(t, err, "another client is served while OnSessionActivated does not return")
	_, err = first.Node(ua.NewNumericNodeID(0, id.ServerServerStatusState)).Value(ctx)
	require.NoError(t, err)

	// The share of the sessions fills; the rejections are still reported.
	before := rejectedNow(srv, LimitSessionEventNotReported)
	for range 100 {
		srv.observeConnectionOpened(nil)
	}
	require.Positive(t, rejectedNow(srv, LimitSessionEventNotReported)-before)
	srv.observeRejected(Rejection{Service: RejectedCreateSession})
	require.Zero(t, rejectedNow(srv, LimitRejectionNotReported))
	release()
	require.Eventually(t, func() bool { return o.activated.Load() >= 2 && o.rejected.Load() >= 1 }, 10*time.Second, time.Millisecond)
}
