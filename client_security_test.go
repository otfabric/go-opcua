// SPDX-License-Identifier: MIT

package opcua_test

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
	"github.com/otfabric/go-opcua/uasc"
)

// securityEvents collects the security events of a client.
type securityEvents chan opcua.ClientSecurityEvent

func (r securityEvents) ObserveSecurity(e opcua.ClientSecurityEvent) { r <- e }

// next returns the next event of the kind, skipping the others.
func (r securityEvents) next(t *testing.T, kind opcua.ClientSecurityEventKind) opcua.ClientSecurityEvent {
	t.Helper()
	timeout := time.After(30 * time.Second)
	for {
		select {
		case e := <-r:
			if e.Kind == kind {
				return e
			}
		case <-timeout:
			t.Fatalf("no %s event", kind)
		}
	}
}

// none checks that no event of the kind is waiting.
func (r securityEvents) none(t *testing.T, kind opcua.ClientSecurityEventKind) {
	t.Helper()
	for {
		select {
		case e := <-r:
			require.NotEqual(t, kind, e.Kind, "unexpected event %+v", e)
		default:
			return
		}
	}
}

// TestClientSecurityCertificates: the client reports the server certificates
// it accepts, trusted or not verified, and those it refuses, with their
// thumbprint.
func TestClientSecurityCertificates(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	p, err := testpki.Get()
	require.NoError(t, err)
	srv, err := server.New(
		server.EndPoint("localhost", 0), server.ApplicationURI(testpki.ServerAppURI),
		server.Certificate(p.ServerCert), server.PrivateKey(p.ServerKey),
		server.InsecureNoSecurity(),
		server.EnableSecurity("Basic256Sha256", ua.MessageSecurityModeSign),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous),
		testutil.TrustTestClients(),
	)
	require.NoError(t, err)
	require.NoError(t, srv.Start(ctx))
	cleanup.Register(t, func() { _ = srv.Close() })
	url := fmt.Sprintf("opc.tcp://localhost:%d", srv.Port())
	eps, err := opcua.GetEndpoints(ctx, url)
	require.NoError(t, err)
	ep, err := opcua.SelectEndpoint(eps, ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSign, p.ClientCert)
	require.NoError(t, err)
	serverCert, err := x509.ParseCertificate(p.ServerCert)
	require.NoError(t, err)
	clientCert, err := x509.ParseCertificate(p.ClientCert)
	require.NoError(t, err)
	thumbprint := hex.EncodeToString(uapolicy.Thumbprint(p.ServerCert))

	connect := func(more ...opcua.Option) (securityEvents, error) {
		events := make(securityEvents, 64)
		c, err := opcua.NewClient(url, append([]opcua.Option{
			opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous), opcua.AutoReconnect(false),
			opcua.ApplicationURI(testpki.ClientAppURI), opcua.Certificate(p.ClientCert), opcua.PrivateKey(p.ClientKey),
			opcua.WithSecurityObserver(events, 0),
		}, more...)...)
		require.NoError(t, err)
		err = c.Connect(ctx)
		require.NoError(t, c.Close(ctx)) // delivers what is queued
		require.Zero(t, c.SecurityEventsDropped())
		return events, err
	}

	events, err := connect(opcua.TrustedCertificates(serverCert))
	require.NoError(t, err)
	e := events.next(t, opcua.SecurityEventCertificateAccepted)
	require.True(t, e.Trusted)
	require.Equal(t, ua.StatusOK, e.Status)
	require.Equal(t, thumbprint, e.CertificateThumbprint)
	require.Equal(t, url, e.EndpointURL)
	require.False(t, e.Time.IsZero())
	events.none(t, opcua.SecurityEventCertificateRefused)

	events, err = connect(opcua.InsecureSkipVerify())
	require.NoError(t, err)
	require.False(t, events.next(t, opcua.SecurityEventCertificateAccepted).Trusted)

	events, err = connect(opcua.TrustedCertificates(clientCert))
	require.Error(t, err)
	e = events.next(t, opcua.SecurityEventCertificateRefused)
	require.True(t, e.Status&0x80000000 != 0, "status %v", e.Status)
	require.Equal(t, thumbprint, e.CertificateThumbprint)
	require.NotEmpty(t, e.Reason)
	events.none(t, opcua.SecurityEventCertificateAccepted)
}

// TestClientSecurityChannelRefused: an OpenSecureChannel the server refuses
// is reported with the status the server answered.
func TestClientSecurityChannelRefused(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	p, err := testpki.Get()
	require.NoError(t, err)
	// The server trusts no client.
	srv, err := server.New(
		server.EndPoint("localhost", 0), server.ApplicationURI(testpki.ServerAppURI),
		server.Certificate(p.ServerCert), server.PrivateKey(p.ServerKey),
		server.InsecureNoSecurity(),
		server.EnableSecurity("Basic256Sha256", ua.MessageSecurityModeSign),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous),
	)
	require.NoError(t, err)
	require.NoError(t, srv.Start(ctx))
	cleanup.Register(t, func() { _ = srv.Close() })
	url := fmt.Sprintf("opc.tcp://localhost:%d", srv.Port())
	eps, err := opcua.GetEndpoints(ctx, url)
	require.NoError(t, err)
	ep, err := opcua.SelectEndpoint(eps, ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSign, p.ClientCert)
	require.NoError(t, err)

	events := make(securityEvents, 64)
	c, err := opcua.NewClient(url,
		opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous), opcua.AutoReconnect(false), opcua.InsecureSkipVerify(),
		opcua.ApplicationURI(testpki.ClientAppURI), opcua.Certificate(p.ClientCert), opcua.PrivateKey(p.ClientKey),
		opcua.WithSecurityObserver(events, 0))
	require.NoError(t, err)
	require.ErrorIs(t, c.Connect(ctx), ua.StatusBadSecurityChecksFailed)
	require.NoError(t, c.Close(ctx))
	e := events.next(t, opcua.SecurityEventChannelRefused)
	require.Equal(t, ua.StatusBadSecurityChecksFailed, e.Status)
	require.Equal(t, "OpenSecureChannel", e.Service)
}

// deniedNode is the node the read handler of deniedReads refuses.
var deniedNode = ua.NewStringNodeID(1, "denied")

// deniedReads is a Read handler of the scripted server that refuses with st
// a read of deniedNode, and answers the others with Bad_NodeIdUnknown.
func deniedReads(st func() ua.StatusCode) server.Handler {
	return func(_ context.Context, _ *uasc.SecureChannel, r ua.Request, _ uint32) (ua.Response, error) {
		req := r.(*ua.ReadRequest)
		if len(req.NodesToRead) > 0 && req.NodesToRead[0].NodeID.Equal(deniedNode) {
			return nil, st()
		}
		res := &ua.ReadResponse{ResponseHeader: okHeader(req)}
		for range req.NodesToRead {
			res.Results = append(res.Results, &ua.DataValue{Status: ua.StatusBadNodeIDUnknown})
		}
		return res, nil
	}
}

// readDenied reads deniedNode.
func readDenied(c *opcua.Client) error {
	_, err := c.Read(context.Background(), &ua.ReadRequest{NodesToRead: []*ua.ReadValueID{{NodeID: deniedNode, AttributeID: ua.AttributeIDValue}}})
	return err
}

// refuseWith is a handler of the scripted server that refuses with st.
func refuseWith(st ua.StatusCode) server.Handler {
	return func(context.Context, *uasc.SecureChannel, ua.Request, uint32) (ua.Response, error) {
		return nil, st
	}
}

// TestClientSecuritySessionRefused: a CreateSession the server refuses is
// reported.
func TestClientSecuritySessionRefused(t *testing.T) {
	t.Parallel()
	_, url := newScriptedServer(t, map[uint16]server.Handler{
		id.CreateSessionRequestEncodingDefaultBinary: refuseWith(ua.StatusBadTooManySessions),
	})
	events := make(securityEvents, 64)
	c := newCovClient(t, url, opcua.WithSecurityObserver(events, 0))
	require.ErrorIs(t, c.Connect(context.Background()), ua.StatusBadTooManySessions)
	e := events.next(t, opcua.SecurityEventSessionRefused)
	require.Equal(t, ua.StatusBadTooManySessions, e.Status)
	require.Equal(t, "CreateSession", e.Service)
	require.NotZero(t, e.Keys.SecureChannelID)
	require.NotZero(t, e.Keys.TokenID)
	require.NotZero(t, e.Keys.RequestHandle)
	require.Zero(t, e.Keys.Session, "there is no session yet")
}

// TestClientSecurityActivateRefused: an ActivateSession the server refuses
// is reported with the observation identifier of the session.
func TestClientSecurityActivateRefused(t *testing.T) {
	t.Parallel()
	_, url := newScriptedServer(t, map[uint16]server.Handler{
		id.ActivateSessionRequestEncodingDefaultBinary: refuseWith(ua.StatusBadIdentityTokenRejected),
	})
	events := make(securityEvents, 64)
	c := newCovClient(t, url, opcua.WithSecurityObserver(events, 0))
	require.ErrorIs(t, c.Connect(context.Background()), ua.StatusBadIdentityTokenRejected)
	e := events.next(t, opcua.SecurityEventActivateSessionRefused)
	require.Equal(t, ua.StatusBadIdentityTokenRejected, e.Status)
	require.Equal(t, "ActivateSession", e.Service)
	require.NotZero(t, e.Keys.Session)
	require.NotZero(t, e.Keys.SecureChannelID)
}

// TestClientSecurityServiceRefused: a request the server refuses for a
// security reason is reported, with the keys of its channel, session and
// request; another failure is not.
func TestClientSecurityServiceRefused(t *testing.T) {
	t.Parallel()
	var denied atomic.Bool
	denied.Store(true)
	_, url := newScriptedServer(t, map[uint16]server.Handler{id.ReadRequestEncodingDefaultBinary: deniedReads(func() ua.StatusCode {
		if denied.Load() {
			return ua.StatusBadUserAccessDenied
		}
		return ua.StatusBadInternalError
	})})
	events := make(securityEvents, 64)
	c := connectCovClient(t, url, opcua.SkipNamespaceUpdate(), opcua.WithSecurityObserver(events, 0))
	require.ErrorIs(t, readDenied(c), ua.StatusBadUserAccessDenied)
	e := events.next(t, opcua.SecurityEventServiceRefused)
	require.Equal(t, ua.StatusBadUserAccessDenied, e.Status)
	require.Equal(t, "Read", e.Service)
	require.NotZero(t, e.Keys.Session)
	require.NotZero(t, e.Keys.SecureChannelID)
	require.NotZero(t, e.Keys.RequestHandle)

	denied.Store(false)
	require.ErrorIs(t, readDenied(c), ua.StatusBadInternalError)
	require.NoError(t, c.Close(context.Background()))
	events.none(t, opcua.SecurityEventServiceRefused)
}

// TestClientSecurityNotificationsLost: a notification message the server no
// longer has for Republish is reported as lost.
//
// Not parallel: the Publish hook is global while it is installed.
func TestClientSecurityNotificationsLost(t *testing.T) {
	republish := func(_ context.Context, _ *uasc.SecureChannel, r ua.Request, _ uint32) (ua.Response, error) {
		return nil, ua.StatusBadMessageNotAvailable
	}
	_, url := newScriptedServer(t, map[uint16]server.Handler{id.RepublishRequestEncodingDefaultBinary: republish})
	events := make(securityEvents, 64)
	c := connectCovClient(t, url, opcua.WithSecurityObserver(events, 0))
	ctx := context.Background()

	script := make(chan *ua.PublishResponse)
	restore := opcua.TestingPublishHook(c, func(ctx context.Context, _ func([]*ua.SubscriptionAcknowledgement) (*ua.PublishResponse, error), acks []*ua.SubscriptionAcknowledgement) (*ua.PublishResponse, error) {
		select {
		case res := <-script:
			res.Results = make([]ua.StatusCode, len(acks))
			return res, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	cleanup.Register(t, restore)

	notifs := make(chan *opcua.PublishNotificationData, 16)
	sub, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: time.Second}, notifs)
	require.NoError(t, err)
	msg := func(seq uint32) *ua.NotificationMessage {
		return &ua.NotificationMessage{SequenceNumber: seq, PublishTime: time.Now(), NotificationData: []*ua.ExtensionObject{ua.NewExtensionObject(&ua.DataChangeNotification{
			MonitoredItems: []*ua.MonitoredItemNotification{{ClientHandle: 1, Value: valueDV(int32(seq))}},
		})}}
	}
	script <- &ua.PublishResponse{SubscriptionID: sub.SubscriptionID, NotificationMessage: msg(1), AvailableSequenceNumbers: []uint32{1}}
	<-notifs
	// 2 is missing; the server lists it, but no longer has it when it is
	// asked for it.
	script <- &ua.PublishResponse{SubscriptionID: sub.SubscriptionID, NotificationMessage: msg(3), AvailableSequenceNumbers: []uint32{1, 2, 3}}
	e := events.next(t, opcua.SecurityEventNotificationsLost)
	require.Equal(t, sub.SubscriptionID, e.Keys.SubscriptionID)
	require.Equal(t, uint32(2), e.FirstSequenceNumber)
	require.Equal(t, uint32(2), e.LastSequenceNumber)
	require.Equal(t, ua.StatusBadMessageNotAvailable, e.Status)
	require.NotZero(t, e.Keys.Session)
}

// TestClientSecurityReverseRefused: a reverse connection whose ServerUri is
// not that of the server certificate the client is configured with is
// refused and reported.
func TestClientSecurityReverseRefused(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	p, err := testpki.Get()
	require.NoError(t, err)

	events := make(securityEvents, 64)
	c, err := opcua.NewClient("",
		opcua.ReverseConnect("127.0.0.1:0"),
		opcua.SecurityPolicy(ua.SecurityPolicyURIBasic256Sha256), opcua.SecurityMode(ua.MessageSecurityModeSign),
		opcua.RemoteCertificate(p.ServerCert),
		opcua.Certificate(p.ClientCert), opcua.PrivateKey(p.ClientKey),
		opcua.DialTimeout(2*time.Second), opcua.AutoReconnect(false),
		opcua.WithSecurityObserver(events, 0))
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = c.Close(context.Background()) })
	l, err := opcua.TestingReverseListener(ctx, c)
	require.NoError(t, err)

	// A server whose ApplicationUri is not that of the certificate.
	testutil.NewTestServer(t,
		server.ApplicationURI("urn:otfabric:test:another"),
		server.WithReverseConnect("opc.tcp://"+l.Addr().String(),
			server.ReverseConnectRetryInterval(20*time.Millisecond, 200*time.Millisecond)),
	)
	require.Error(t, c.Connect(ctx))
	e := events.next(t, opcua.SecurityEventReverseConnectRefused)
	require.Equal(t, "urn:otfabric:test:another", e.ServerURI)
	require.NotNil(t, e.RemoteAddr)
	require.NotEmpty(t, e.Reason)
}

// TestClientSecurityObserverFails: an observer that panics or ends its
// goroutine changes nothing: the client connects and the next events are
// delivered.
func TestClientSecurityObserverFails(t *testing.T) {
	t.Parallel()
	_, url := newScriptedServer(t, map[uint16]server.Handler{
		id.ReadRequestEncodingDefaultBinary: deniedReads(func() ua.StatusCode { return ua.StatusBadUserAccessDenied }),
	})
	var calls atomic.Int32
	got := make(chan opcua.ClientSecurityEvent, 16)
	c := connectCovClient(t, url, opcua.SkipNamespaceUpdate(), opcua.WithSecurityObserver(opcua.ClientSecurityObserverFunc(func(e opcua.ClientSecurityEvent) {
		switch calls.Add(1) {
		case 1:
			panic("observer")
		case 2:
			runtime.Goexit()
		}
		got <- e
	}), 4))
	for range 3 {
		require.ErrorIs(t, readDenied(c), ua.StatusBadUserAccessDenied)
	}
	select {
	case e := <-got:
		require.Equal(t, opcua.SecurityEventServiceRefused, e.Kind)
	case <-time.After(30 * time.Second):
		t.Fatal("no event after the observer failed")
	}
}

// readAllocsV150 is what a Read of TestClientSecurityNoObserverAllocs, the
// client and the server in one process, allocates at v1.50.0 (measured
// there: 378 to 379).
const readAllocsV150 = 379

// TestClientSecurityNoObserverAllocs: without an observer a request
// allocates no more than at v1.50.0.
func TestClientSecurityNoObserverAllocs(t *testing.T) {
	if raceEnabled {
		t.Skip("allocation counts are pinned without the race detector")
	}
	_, url := newScriptedServer(t, nil)
	c := connectCovClient(t, url)
	ctx := context.Background()
	req := &ua.ReadRequest{NodesToRead: []*ua.ReadValueID{{NodeID: ua.NewNumericNodeID(0, id.ServerServerStatusState), AttributeID: ua.AttributeIDValue}}}
	_, err := c.Read(ctx, req)
	require.NoError(t, err)
	allocs := testing.AllocsPerRun(50, func() {
		_, _ = c.Read(ctx, req)
	})
	t.Logf("allocations of a Read without an observer: %v", allocs)
	require.LessOrEqual(t, allocs, float64(readAllocsV150))
}
