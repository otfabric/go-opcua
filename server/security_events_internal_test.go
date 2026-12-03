// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// secEvents records security events.
type secEvents struct {
	mu     sync.Mutex
	events []SecurityEvent
}

func (r *secEvents) ObserveSecurity(e SecurityEvent) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
}

func (r *secEvents) wait(t *testing.T, match func(SecurityEvent) bool) SecurityEvent {
	t.Helper()
	var got SecurityEvent
	require.Eventually(t, func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		for _, e := range r.events {
			if match(e) {
				got = e
				return true
			}
		}
		return false
	}, 10*time.Second, 5*time.Millisecond)
	return got
}

func (r *secEvents) count(match func(SecurityEvent) bool) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, e := range r.events {
		if match(e) {
			n++
		}
	}
	return n
}

func kindIs(k SecurityEventKind) func(SecurityEvent) bool {
	return func(e SecurityEvent) bool { return e.Kind == k }
}

// observedServer returns a server that is not started, with rec as its
// SecurityObserver, and the context of a Read of a session of it.
func observedServer(t *testing.T, rec *secEvents, opts SecurityObserverOptions, more ...Option) (*Server, *session, context.Context) {
	t.Helper()
	s, err := New(append([]Option{EndPoint("localhost", 0), WithSecurityObserver(rec, opts)}, more...)...)
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = s.Close() })
	sess := s.sb.NewSession()
	ctx := s.withRequestObs(context.Background(), nil, sess, 7, &ua.ReadRequest{RequestHeader: &ua.RequestHeader{RequestHandle: 9}})
	return s, sess, ctx
}

// testVariable adds a Variable without RolePermissions to s.
func testVariable(s *Server) *ua.NodeID {
	return NewNodeNameSpace(s, "urn:security-events").AddNewVariableStringNode("v", int32(1)).ID()
}

// refuseGuard refuses every write and call.
type refuseGuard struct{}

func (refuseGuard) CheckWrite(context.Context, *Session, *ua.NodeID) ua.StatusCode {
	return ua.StatusBadUserAccessDenied
}

func (refuseGuard) CheckCall(context.Context, *Session, *ua.NodeID, *ua.NodeID) ua.StatusCode {
	return ua.StatusBadUserAccessDenied
}

// TestSecurityDecisionChecks: the check that decided is reported for each
// kind of operation, an allowed one when Decisions asks for it; nothing
// outside a request of a client.
func TestSecurityDecisionChecks(t *testing.T) {
	rec := &secEvents{}
	s, sess, ctx := observedServer(t, rec, SecurityObserverOptions{Decisions: true})
	nid := testVariable(s)
	is := func(check DecisionCheck, st ua.StatusCode) func(SecurityEvent) bool {
		return func(e SecurityEvent) bool {
			return e.Kind == SecurityDecision && e.Check == check && e.Status == st && e.Keys.Session == sess.obsID &&
				e.Keys.RequestID == 7 && e.Keys.RequestHandle == 9 && e.Service == "Read"
		}
	}

	require.Equal(t, ua.StatusOK, s.mayReadHistoryAfter(ctx, sess, nid, nil))
	require.Equal(t, ua.StatusOK, s.checkHistory(ctx, sess, nid, ua.PermissionTypeInsertHistory, &operationsOver{}, nil))
	require.Equal(t, ua.StatusOK, s.checkBrowse(ctx, sess, nid, nil))
	rec.wait(t, is(DecisionAllowed, ua.StatusOK))
	require.Eventually(t, func() bool { return rec.count(is(DecisionAllowed, ua.StatusOK)) == 3 }, 10*time.Second, 5*time.Millisecond)

	// Mandated, before an application that is asked.
	s.AddGuard(refuseGuard{})
	no := func() ua.StatusCode { return ua.StatusBadNotReadable }
	require.Equal(t, ua.StatusBadNotReadable, s.mayReadHistoryAfter(ctx, sess, nid, no))
	require.Equal(t, ua.StatusBadNotReadable, s.checkBrowse(ctx, sess, nid, no))
	require.Equal(t, ua.StatusBadNotReadable, s.checkHistory(ctx, sess, nid, ua.PermissionTypeInsertHistory, &operationsOver{}, no))
	require.Equal(t, ua.StatusBadNotReadable, s.checkCallAfter(ctx, sess, nid, nid, no))
	require.Equal(t, ua.StatusBadNotReadable, s.checkReadAttributeAfter(ctx, sess, nid, ua.AttributeIDValue, no))
	st, _ := s.checkWriteAttributeAfter(ctx, sess, nid, ua.AttributeIDValue, no)
	require.Equal(t, ua.StatusBadNotReadable, st)
	require.Eventually(t, func() bool { return rec.count(is(DecisionMandated, ua.StatusBadNotReadable)) == 6 }, 10*time.Second, 5*time.Millisecond)

	// The Guard.
	st, _ = s.checkWriteAttributeAfter(ctx, sess, nid, ua.AttributeIDValue, nil)
	require.Equal(t, ua.StatusBadUserAccessDenied, st)
	require.Equal(t, ua.StatusBadUserAccessDenied, s.checkHistory(ctx, sess, nid, ua.PermissionTypeInsertHistory, &operationsOver{}, nil))
	st, _ = s.guardCall(ctx, sess, nid, nid)
	require.Equal(t, ua.StatusBadUserAccessDenied, st)
	require.Eventually(t, func() bool { return rec.count(is(DecisionGuard, ua.StatusBadUserAccessDenied)) == 3 }, 10*time.Second, 5*time.Millisecond)

	// Outside a request: nothing.
	before := rec.count(func(SecurityEvent) bool { return true })
	_ = s.checkReadAttributeAfter(context.Background(), sess, nid, ua.AttributeIDValue, no)
	s.ReportSecurityEvent(SecurityEvent{Reason: "mark"})
	rec.wait(t, func(e SecurityEvent) bool { return e.Reason == "mark" })
	require.Equal(t, before+1, rec.count(func(SecurityEvent) bool { return true }))
}

// refusingAccess refuses what it is asked with Bad_UserAccessDenied.
type refusingAccess struct{ DefaultAccessController }

func (refusingAccess) CheckRead(context.Context, *Session, *ua.NodeID) ua.StatusCode {
	return ua.StatusBadUserAccessDenied
}

func (refusingAccess) CheckWrite(context.Context, *Session, *ua.NodeID) ua.StatusCode {
	return ua.StatusBadUserAccessDenied
}

func (refusingAccess) CheckCall(context.Context, *Session, *ua.NodeID) ua.StatusCode {
	return ua.StatusBadUserAccessDenied
}

func (refusingAccess) CheckBrowse(context.Context, *Session, *ua.NodeID) ua.StatusCode {
	return ua.StatusBadUserAccessDenied
}

// TestSecurityDecisionAccessController: the AccessController is named as
// the check that refused; without Decisions an allowed operation is not
// reported.
func TestSecurityDecisionAccessController(t *testing.T) {
	rec := &secEvents{}
	s, sess, ctx := observedServer(t, rec, SecurityObserverOptions{}, WithAccessController(refusingAccess{}))
	nid := testVariable(s)
	require.Equal(t, ua.StatusBadUserAccessDenied, s.mayReadHistoryAfter(ctx, sess, nid, nil))
	require.Equal(t, ua.StatusBadUserAccessDenied, s.checkHistory(ctx, sess, nid, ua.PermissionTypeInsertHistory, &operationsOver{}, nil))
	require.Equal(t, ua.StatusBadUserAccessDenied, s.checkBrowse(ctx, sess, nid, nil))
	require.Equal(t, ua.StatusBadUserAccessDenied, s.checkCallAfter(ctx, sess, nid, nid, nil))
	st, _ := s.checkWriteAttributeAfter(ctx, sess, nid, ua.AttributeIDValue, nil)
	require.Equal(t, ua.StatusBadUserAccessDenied, st)
	byAC := func(e SecurityEvent) bool { return e.Kind == SecurityDecision && e.Check == DecisionAccessController }
	require.Eventually(t, func() bool { return rec.count(byAC) == 5 }, 10*time.Second, 5*time.Millisecond)
	require.Zero(t, rec.count(func(e SecurityEvent) bool { return e.Check == DecisionAllowed }))
}

// TestSecurityLimitsAndResponses: a limit that is reached, and a response
// that cannot be sent, are reported.
func TestSecurityLimitsAndResponses(t *testing.T) {
	rec := &secEvents{}
	s, _, ctx := observedServer(t, rec, SecurityObserverOptions{Responses: true})
	s.limitHit(limConnectionRefused, transportTCP, 2)
	require.Eventually(t, func() bool {
		return rec.count(func(e SecurityEvent) bool {
			return e.Kind == SecurityLimit && e.Limit == LimitConnectionRefused && e.Transport == transportTCP
		}) == 2
	}, 10*time.Second, 5*time.Millisecond)

	s.securityResponse(ctx, SecurityResponsePrepared, ua.StatusBadTimeout)
	p := rec.wait(t, kindIs(SecurityResponsePrepared))
	require.Equal(t, ua.StatusBadTimeout, p.Status)
	require.Equal(t, "Read", p.Service)

	resp := &ua.ReadResponse{ResponseHeader: &ua.ResponseHeader{RequestHandle: 5}}
	s.securityResponseSent(nil, 3, resp, errors.New("gone"))
	s.securityResponseSent(nil, 4, resp, ua.StatusBadEncodingLimitsExceeded)
	sent := rec.wait(t, func(e SecurityEvent) bool { return e.Kind == SecurityResponseSent && e.Keys.RequestID == 3 })
	require.Equal(t, ua.StatusBadCommunicationError, sent.Status)
	require.Equal(t, "Read", sent.Service)
	require.Equal(t, uint32(5), sent.Keys.RequestHandle)
	sent = rec.wait(t, func(e SecurityEvent) bool { return e.Kind == SecurityResponseSent && e.Keys.RequestID == 4 })
	require.Equal(t, ua.StatusBadEncodingLimitsExceeded, sent.Status)

	// Push management.
	m := ua.NewNumericNodeID(0, 12737)
	s.auditPush(ctx, &pushReport{}, "ApplyChanges", ua.NewNumericNodeID(0, 12637), m, nil, nil, ua.StatusBadUserAccessDenied)
	push := rec.wait(t, func(e SecurityEvent) bool { return e.Kind == SecurityApplication && e.Service == "push" })
	require.Equal(t, "ApplyChanges", push.Reason)
	require.Equal(t, ua.StatusBadUserAccessDenied, push.Status)
	require.True(t, push.NodeID.Equal(m))
	require.Equal(t, uint32(7), push.Keys.RequestID)
}

// TestSecurityEventsNone: without an observer nothing is reported and the
// request path allocates nothing for it.
func TestSecurityEventsNone(t *testing.T) {
	s, err := New(EndPoint("localhost", 0))
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = s.Close() })
	sess := s.sb.NewSession()
	ctx := context.Background()
	req := &ua.ReadRequest{}
	require.Equal(t, ctx, s.withRequestObs(ctx, nil, sess, 1, req))
	require.Zero(t, s.SecurityEventsDropped())
	nid := ua.NewNumericNodeID(0, 2256)
	if !raceEnabled {
		require.Zero(t, testing.AllocsPerRun(100, func() {
			s.withRequestObs(ctx, nil, sess, 1, req)
			_ = s.refusedBy(ctx, DecisionGuard, nid, 0, ua.StatusBadUserAccessDenied)
			_ = s.allowedOp(ctx, nid, 0)
			s.securityResponse(ctx, SecurityResponsePrepared, ua.StatusOK)
			s.securitySessionClosed(sess, SessionClosedByClient)
			s.securityLimit(LimitConnectionRefused, transportTCP)
			s.securityMethod(ctx, "push", "x", nid, ua.StatusOK, nil)
			s.securityReported(ctx, nil)
		}))
	}
}

// TestSecurityEventsUAJSON: the connections of opcua+uajson and the
// responses of opc.https are reported.
func TestSecurityEventsUAJSON(t *testing.T) {
	rec := &secEvents{}
	_, url, c, wss := startUAJSONServer(t, InsecureNoSecurity(), WithSecurityObserver(rec, SecurityObserverOptions{Responses: true}))
	conn := wssJSONClient(t, wss)
	r := roundTrip(t, conn, `{"UaTypeId":"i=426","RequestHeader":{"RequestHandle":11}}`)
	require.Equal(t, uint32(11), r.Header().RequestHandle)
	require.NoError(t, conn.Close())
	accepted := rec.wait(t, func(e SecurityEvent) bool {
		return e.Kind == SecurityConnectionAccepted && e.Transport == transportUAJSON
	})
	require.NotNil(t, accepted.RemoteAddr)
	rec.wait(t, func(e SecurityEvent) bool {
		return e.Kind == SecurityConnectionClosed && e.Transport == transportUAJSON
	})

	resp, _ := postJSON(t, c, url, uasc.HTTPSJSONContentType, "", []byte(`{"UaTypeId":"i=426","RequestHeader":{"RequestHandle":21}}`))
	require.Equal(t, http.StatusOK, resp.StatusCode)
	sent := rec.wait(t, func(e SecurityEvent) bool { return e.Kind == SecurityResponseSent && e.Keys.RequestHandle == 21 })
	require.Equal(t, ua.StatusOK, sent.Status)
	require.Equal(t, "GetEndpoints", sent.Service)
}

// TestSecurityDecisionNodeManagementAndAuthorizers: the refusals of node
// management and of the Authorizers of the Methods of the server are
// reported with the check that decided.
func TestSecurityDecisionNodeManagementAndAuthorizers(t *testing.T) {
	rec := &secEvents{}
	s, sess, ctx := observedServer(t, rec, SecurityObserverOptions{}, WithAccessController(refusingAccess{}))
	nid := testVariable(s)
	nm := &NodeManagementService{srv: s}
	require.Equal(t, ua.StatusBadUserAccessDenied, nm.mayChangeEnd(ctx, sess, nid, ua.PermissionTypeAddReference))
	require.Equal(t, ua.StatusBadUserAccessDenied, nm.allowed(ctx, sess, nodeManagementOp{node: nid}))
	byAC := func(e SecurityEvent) bool {
		return e.Kind == SecurityDecision && e.Check == DecisionAccessController && e.NodeID.Equal(nid)
	}
	require.Eventually(t, func() bool { return rec.count(byAC) == 2 }, 10*time.Second, 5*time.Millisecond)

	s.cfg.accessController = NewRBACAccessController(s)
	refuse := func(NodeManagementAccessController, *Session) ua.StatusCode { return ua.StatusBadUserAccessDenied }
	require.Equal(t, ua.StatusBadUserAccessDenied, nm.allowed(ctx, sess, nodeManagementOp{node: nid, controller: refuse}))
	require.Eventually(t, func() bool { return rec.count(byAC) == 3 }, 10*time.Second, 5*time.Millisecond)

	require.Equal(t, ua.StatusOK, authorizedBy(ctx, "Allowed", ua.StatusOK))
	require.Equal(t, ua.StatusBadUserAccessDenied, authorizedBy(ctx, "ApplyChanges", ua.StatusBadUserAccessDenied))
	require.Equal(t, ua.StatusBadUserAccessDenied, authorizedBy(context.Background(), "Outside", ua.StatusBadUserAccessDenied))
	a := rec.wait(t, func(e SecurityEvent) bool { return e.Check == DecisionAuthorizer })
	require.Equal(t, "ApplyChanges", a.Reason)
	require.Equal(t, ua.StatusBadUserAccessDenied, a.Status)
	require.Equal(t, uint32(7), a.Keys.RequestID)
	require.Equal(t, 1, rec.count(func(e SecurityEvent) bool { return e.Check == DecisionAuthorizer }))
}

// TestSecurityEventsRenewedAndSessionRefused: the renewal of a SecureChannel
// is reported under the SecureChannelId of the channel with the TokenId of
// the new token (Part 4 §5.5.2), and an ActivateSession the server refuses
// for a reason other than the user identity, here a session it does not know
// (Bad_SessionIdInvalid), as a refused session.
func TestSecurityEventsRenewedAndSessionRefused(t *testing.T) {
	rec := &secEvents{}
	_, url := cycleServer(t, WithSecurityObserver(rec, SecurityObserverOptions{}))
	_, sc, err := openChannel(t, url)
	require.NoError(t, err)
	opened := rec.wait(t, func(e SecurityEvent) bool { return e.Kind == SecurityChannelOpened })

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	require.NoError(t, sc.Renew(ctx))
	renewed := rec.wait(t, func(e SecurityEvent) bool { return e.Kind == SecurityChannelRenewed })
	require.Equal(t, ua.StatusOK, renewed.Status)
	require.Equal(t, "OpenSecureChannel", renewed.Service)
	require.Equal(t, opened.Keys.SecureChannelID, renewed.Keys.SecureChannelID)
	require.Equal(t, opened.Keys.Connection, renewed.Keys.Connection)
	require.NotEqual(t, opened.Keys.TokenID, renewed.Keys.TokenID)
	require.Equal(t, sc.SecurityTokenID(), renewed.Keys.TokenID)

	_, err = send(sc, &ua.ActivateSessionRequest{
		RequestHeader:     &ua.RequestHeader{AuthenticationToken: ua.NewByteStringNodeID(0, []byte("unknown")), Timestamp: time.Now()},
		UserIdentityToken: ua.NewExtensionObject(&ua.AnonymousIdentityToken{PolicyID: "anonymous"}),
	})
	require.ErrorIs(t, err, ua.StatusBadSessionIDInvalid)
	refused := rec.wait(t, func(e SecurityEvent) bool { return e.Kind == SecuritySessionRefused })
	require.Equal(t, ua.StatusBadSessionIDInvalid, refused.Status)
	require.Equal(t, "ActivateSession", refused.Service)
	require.NotZero(t, refused.Keys.RequestHandle, "the one the channel gave the request")
	require.Equal(t, opened.Keys.SecureChannelID, refused.Keys.SecureChannelID)
	require.Zero(t, refused.Keys.Session, "no session is known")
	rec.mu.Lock()
	for _, e := range rec.events {
		require.NotEqual(t, SecurityIdentityRejected, e.Kind)
	}
	rec.mu.Unlock()
}

// TestSecurityEventsReportedInRequest: an audit event that application code
// reports with ReportAuditEvent while it handles a request, here in a
// Method, is reported with the keys of that request: its SecureChannel,
// session, RequestId and RequestHandle, and where it came from.
func TestSecurityEventsReportedInRequest(t *testing.T) {
	rec := &secEvents{}
	s, url := cycleServer(t, WithSecurityObserver(rec, SecurityObserverOptions{}))
	object, method := ua.NewNumericNodeID(0, id.Server), ua.NewNumericNodeID(0, id.ServerGetMonitoredItems)
	s.RegisterMethod(object, method, func(ctx context.Context, _, _ *ua.NodeID, _ []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		s.ReportAuditEvent(ctx, &BaseEvent{SourceName: "app", Message: ua.NewLocalizedText("reported in a Call")})
		return []*ua.Variant{ua.MustVariant([]uint32{}), ua.MustVariant([]uint32{})}, ua.StatusOK
	})

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c, err := opcua.NewClient(url, opcua.InsecureNoSecurity(), opcua.AutoReconnect(false))
	require.NoError(t, err)
	require.NoError(t, c.Connect(ctx))
	cleanup.Register(t, func() { _ = c.Close(context.Background()) })
	res, err := c.Call(ctx, &ua.CallMethodRequest{ObjectID: object, MethodID: method, InputArguments: []*ua.Variant{ua.MustVariant(uint32(1))}})
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, res.StatusCode)

	activated := rec.wait(t, func(e SecurityEvent) bool { return e.Kind == SecuritySessionActivated })
	got := rec.wait(t, func(e SecurityEvent) bool { return e.Kind == SecurityApplication && e.Service == "app" })
	require.Equal(t, "reported in a Call", got.Reason)
	require.Equal(t, ua.StatusOK, got.Status)
	require.Equal(t, activated.Keys.Session, got.Keys.Session)
	require.NotZero(t, got.Keys.Session)
	require.Equal(t, c.SecureChannel().SecureChannelID(), got.Keys.SecureChannelID)
	require.NotZero(t, got.Keys.RequestID)
	require.NotZero(t, got.Keys.RequestHandle)
	require.NotNil(t, got.RemoteAddr)
}
