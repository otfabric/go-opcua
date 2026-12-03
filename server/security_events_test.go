// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// securityRecorder records the security events of a server.
type securityRecorder struct {
	mu     sync.Mutex
	events []server.SecurityEvent
}

func (r *securityRecorder) ObserveSecurity(e server.SecurityEvent) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
}

// of returns the events of kind recorded so far that match.
func (r *securityRecorder) of(kind server.SecurityEventKind, match func(server.SecurityEvent) bool) []server.SecurityEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []server.SecurityEvent
	for _, e := range r.events {
		if e.Kind == kind && (match == nil || match(e)) {
			out = append(out, e)
		}
	}
	return out
}

// wait waits for an event of kind that matches and returns the first.
func (r *securityRecorder) wait(t *testing.T, kind server.SecurityEventKind, match func(server.SecurityEvent) bool) server.SecurityEvent {
	t.Helper()
	var got []server.SecurityEvent
	require.Eventually(t, func() bool {
		got = r.of(kind, match)
		return len(got) > 0
	}, 10*time.Second, 5*time.Millisecond, "no %s event", kind)
	return got[0]
}

// refusingReads is an AccessController that refuses to read the node no.
type refusingReads struct {
	server.DefaultAccessController
	no *ua.NodeID
}

func (c *refusingReads) CheckRead(_ context.Context, _ *server.Session, nid *ua.NodeID) ua.StatusCode {
	if nid.Equal(c.no) {
		return ua.StatusBadUserAccessDenied
	}
	return ua.StatusOK
}

func readStatus(t *testing.T, c *opcua.Client, nid *ua.NodeID) ua.StatusCode {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	r, err := c.Read(ctx, &ua.ReadRequest{NodesToRead: []*ua.ReadValueID{{NodeID: nid, AttributeID: ua.AttributeIDValue}}})
	require.NoError(t, err)
	return r.Results[0].Status
}

// TestSecurityEvents: what a server with a SecurityObserver reports of a
// client that connects, opens a channel and a session, reads what it may
// and may not, and closes; with the keys that correlate the events.
func TestSecurityEvents(t *testing.T) {
	rec := &securityRecorder{}
	ac := &refusingReads{}
	var open, roles, refused *server.Node
	f := newEnforcement(t, func(f *enforcement) {
		open = f.ns.AddNewVariableStringNode("sec_open", int32(1))
		roles = f.ns.AddNewVariableStringNode("sec_roles", int32(2))
		refused = f.ns.AddNewVariableStringNode("sec_refused", int32(3))
		permit(t, roles, ua.RoleOperator, ua.PermissionTypeRead)
	}, server.WithAccessController(ac),
		server.WithSecurityObserver(rec, server.SecurityObserverOptions{Decisions: true, Responses: true}))
	ac.no = refused.ID()

	c := f.client(t, "")
	require.Equal(t, ua.StatusOK, readStatus(t, c, open.ID()))
	require.Equal(t, ua.StatusBadUserAccessDenied, readStatus(t, c, roles.ID()))
	require.Equal(t, ua.StatusBadUserAccessDenied, readStatus(t, c, refused.ID()))

	created := rec.wait(t, server.SecuritySessionCreated, nil)
	require.NotZero(t, created.Keys.Session)
	require.NotZero(t, created.Keys.SecureChannelID)
	ch := rec.wait(t, server.SecurityChannelOpened, func(e server.SecurityEvent) bool {
		return e.Keys.SecureChannelID == created.Keys.SecureChannelID
	})
	require.NotZero(t, ch.Keys.TokenID)
	require.Equal(t, ch.Keys.TokenID, created.Keys.TokenID)
	require.Equal(t, ua.SecurityPolicyURINone, ch.SecurityPolicyURI)
	conn := rec.wait(t, server.SecurityConnectionAccepted, func(e server.SecurityEvent) bool {
		return e.Keys.Connection == ch.Keys.Connection
	})
	require.NotZero(t, conn.Keys.Connection)
	require.Equal(t, "opc.tcp", conn.Transport)
	require.NotNil(t, conn.RemoteAddr)
	activated := rec.wait(t, server.SecuritySessionActivated, func(e server.SecurityEvent) bool {
		return e.Keys.Session == created.Keys.Session
	})
	require.Equal(t, ua.UserTokenTypeAnonymous, activated.IdentityType)
	require.Equal(t, "ActivateSession", activated.Service)

	onSession := func(nid *ua.NodeID) func(server.SecurityEvent) bool {
		return func(e server.SecurityEvent) bool {
			return e.Keys.Session == created.Keys.Session && e.NodeID.Equal(nid)
		}
	}
	allowed := rec.wait(t, server.SecurityDecision, onSession(open.ID()))
	require.Equal(t, server.DecisionAllowed, allowed.Check)
	require.Equal(t, ua.StatusOK, allowed.Status)
	require.Equal(t, "Read", allowed.Service)
	require.Equal(t, ua.AttributeIDValue, allowed.AttributeID)
	require.NotZero(t, allowed.Keys.RequestID)
	require.NotZero(t, allowed.Keys.RequestHandle)

	byRoles := rec.wait(t, server.SecurityDecision, onSession(roles.ID()))
	require.Equal(t, server.DecisionRolePermissions, byRoles.Check)
	require.Equal(t, ua.StatusBadUserAccessDenied, byRoles.Status)
	byAC := rec.wait(t, server.SecurityDecision, onSession(refused.ID()))
	require.Equal(t, server.DecisionAccessController, byAC.Check)

	// The response of the request of a decision was prepared and sent.
	sameRequest := func(e server.SecurityEvent) bool {
		return e.Keys.RequestID == allowed.Keys.RequestID && e.Keys.SecureChannelID == allowed.Keys.SecureChannelID
	}
	prepared := rec.wait(t, server.SecurityResponsePrepared, sameRequest)
	require.Equal(t, "Read", prepared.Service)
	require.Equal(t, allowed.Keys.RequestHandle, prepared.Keys.RequestHandle)
	sent := rec.wait(t, server.SecurityResponseSent, sameRequest)
	require.Equal(t, "Read", sent.Service)
	require.Equal(t, ua.StatusOK, sent.Status)
	require.Equal(t, allowed.Keys.RequestHandle, sent.Keys.RequestHandle)

	require.NoError(t, c.Close(context.Background()))
	closed := rec.wait(t, server.SecuritySessionClosed, func(e server.SecurityEvent) bool { return e.Keys.Session == created.Keys.Session })
	require.Equal(t, server.SessionClosedByClient.String(), closed.Reason)
	rec.wait(t, server.SecurityChannelClosed, func(e server.SecurityEvent) bool {
		return e.Keys.SecureChannelID == ch.Keys.SecureChannelID && e.Keys.Connection == ch.Keys.Connection
	})
	rec.wait(t, server.SecurityConnectionClosed, func(e server.SecurityEvent) bool { return e.Keys.Connection == ch.Keys.Connection })
	require.Zero(t, f.srv.SecurityEventsDropped())
}

// TestSecurityEventsRefusals: a refused login is reported as the identity
// token that was rejected; a refused OpenSecureChannel as a refused channel.
// Without SecurityObserverOptions.Decisions only refusals are reported.
func TestSecurityEventsRefusals(t *testing.T) {
	rec := &securityRecorder{}
	var open *server.Node
	f := newEnforcement(t, func(f *enforcement) {
		open = f.ns.AddNewVariableStringNode("sec_open", int32(1))
	}, server.WithSecurityObserver(rec, server.SecurityObserverOptions{}))

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	eps, err := opcua.GetEndpoints(ctx, f.url)
	require.NoError(t, err)
	var none *ua.EndpointDescription
	for _, e := range eps {
		if e.SecurityPolicyURI == ua.SecurityPolicyURINone {
			none = e
		}
	}
	require.NotNil(t, none)
	c, err := opcua.NewClient(f.url, opcua.AutoReconnect(false), opcua.AuthUsername("alice", "wrong"), opcua.InsecureNoSecurity(),
		opcua.SecurityFromEndpoint(none, ua.UserTokenTypeUserName))
	require.NoError(t, err)
	require.Error(t, c.Connect(ctx))
	_ = c.Close(ctx)
	rej := rec.wait(t, server.SecurityIdentityRejected, nil)
	require.Equal(t, ua.UserTokenTypeUserName, rej.IdentityType)
	require.True(t, isBadStatus(rej.Status))
	require.NotZero(t, rej.Keys.Session)

	// A channel whose client certificate the server refuses.
	p, err := testpki.Get()
	require.NoError(t, err)
	chRec := &securityRecorder{}
	url := renewalServer(t, func(*server.Server) {},
		server.WithClientCertificateValidator(func([]byte) error { return ua.StatusBadCertificateUntrusted }),
		server.WithSecurityObserver(chRec, server.SecurityObserverOptions{}))
	_, err = renewalDial(t, url, p.ECC.Client[testpki.CurveP256], opcua.DialTimeout(10*time.Second), opcua.RequestTimeout(10*time.Second))
	require.Error(t, err)
	ch := chRec.wait(t, server.SecurityChannelRefused, nil)
	require.Equal(t, ua.StatusBadCertificateUntrusted, ch.Status)
	require.Equal(t, "OpenSecureChannel", ch.Service)
	require.NotZero(t, ch.Keys.SecureChannelID)
	require.NotZero(t, ch.Keys.Connection)
	require.Zero(t, ch.Keys.TokenID)

	cl := f.client(t, "")
	require.Equal(t, ua.StatusOK, readStatus(t, cl, open.ID()))
	rec.wait(t, server.SecuritySessionActivated, nil)
	require.Empty(t, rec.of(server.SecurityDecision, nil), "allowed decisions without Decisions")
	require.Empty(t, rec.of(server.SecurityResponsePrepared, nil), "responses without Responses")
}

func isBadStatus(st ua.StatusCode) bool { return uint32(st)&0x80000000 != 0 }

// TestSecurityEventsReported: what the application, a package of this module
// (gdsserver, fxserver, through ReportAuditEvent) or push management reports
// reaches the observer, auditing or not; nothing happens without an
// observer.
func TestSecurityEventsReported(t *testing.T) {
	rec := &securityRecorder{}
	srv, err := server.New(server.EndPoint("localhost", 0), server.WithSecurityObserver(rec, server.SecurityObserverOptions{QueueSize: 4}))
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = srv.Close() })

	detail := map[string]string{"what": "test"}
	nid := ua.NewNumericNodeID(1, 7)
	srv.ReportSecurityEvent(server.SecurityEvent{Reason: "own", Detail: detail, NodeID: nid})
	detail["what"] = "changed"
	require.NoError(t, nid.SetIntID(8))
	e := rec.wait(t, server.SecurityApplication, func(e server.SecurityEvent) bool { return e.Reason == "own" })
	require.Equal(t, "test", e.Detail["what"], "the event is a copy")
	require.Equal(t, uint32(7), e.NodeID.IntID(), "the event is a copy")
	require.False(t, e.Time.IsZero())

	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	srv.ReportSecurityEvent(server.SecurityEvent{Kind: server.SecurityLimit, Time: at, Reason: "kept"})
	require.Equal(t, at, rec.wait(t, server.SecurityLimit, func(e server.SecurityEvent) bool { return e.Reason == "kept" }).Time)

	require.False(t, srv.ReportAuditEvent(context.Background(), &server.BaseEvent{
		EventType:  ua.NewNumericNodeID(0, id.AuditEventType),
		SourceName: "GDS/StartSigningRequest",
		Message:    ua.NewLocalizedText("refused"),
		Fields:     map[string]*ua.Variant{"Status": ua.MustVariant(false)},
	}), "no auditing")
	g := rec.wait(t, server.SecurityApplication, func(e server.SecurityEvent) bool { return e.Service == "GDS/StartSigningRequest" })
	require.Equal(t, "refused", g.Reason)
	require.Equal(t, ua.StatusBad, g.Status)
	require.Equal(t, ua.NewNumericNodeID(0, id.AuditEventType).String(), g.Detail["EventType"])

	srv.ReportAuditEvent(context.Background(), &server.BaseEvent{
		SourceName: "status",
		Fields:     map[string]*ua.Variant{"StatusCodeId": ua.MustVariant(ua.StatusBadCertificateInvalid)},
	})
	require.Equal(t, ua.StatusBadCertificateInvalid,
		rec.wait(t, server.SecurityApplication, func(e server.SecurityEvent) bool { return e.Service == "status" }).Status)

	plain, err := server.New(server.EndPoint("localhost", 0))
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = plain.Close() })
	plain.ReportSecurityEvent(server.SecurityEvent{Reason: "nobody"})
	require.Zero(t, plain.SecurityEventsDropped())
}

// TestSecurityObserverContract: an observer that panics or ends its
// goroutine changes no outcome and misses nothing after; the server never
// waits for it: what does not fit in the queue is dropped and counted.
func TestSecurityObserverContract(t *testing.T) {
	release := make(chan struct{})
	var mu sync.Mutex
	var got []string
	obs := server.SecurityObserverFunc(func(e server.SecurityEvent) {
		switch e.Reason {
		case "block":
			<-release
		case "panic":
			panic("observer")
		case "exit":
			runtime.Goexit()
		}
		mu.Lock()
		got = append(got, e.Reason)
		mu.Unlock()
	})
	srv, err := server.New(server.EndPoint("localhost", 0), server.WithSecurityObserver(obs, server.SecurityObserverOptions{QueueSize: 2}))
	require.NoError(t, err)
	srv.ReportSecurityEvent(server.SecurityEvent{Reason: "block"})
	require.Eventually(t, func() bool {
		srv.ReportSecurityEvent(server.SecurityEvent{Reason: "filler"})
		return srv.SecurityEventsDropped() > 0
	}, 10*time.Second, time.Millisecond)
	close(release)
	for _, r := range []string{"panic", "exit", "after"} {
		require.Eventually(t, func() bool { // until it is queued
			dropped := srv.SecurityEventsDropped()
			srv.ReportSecurityEvent(server.SecurityEvent{Reason: r})
			return srv.SecurityEventsDropped() == dropped
		}, 10*time.Second, time.Millisecond)
	}
	require.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(got) > 0 && got[len(got)-1] == "after"
	}, 10*time.Second, 5*time.Millisecond)
	require.NoError(t, srv.Close())
	dropped := srv.SecurityEventsDropped()
	srv.ReportSecurityEvent(server.SecurityEvent{Reason: "late"})
	require.Equal(t, dropped+1, srv.SecurityEventsDropped(), "after Close")
}

// TestSecurityEventsKeys: the GetSecurityKeys calls of the SKS of the server
// are reported with the SecurityGroupId, the kind of identity of the caller
// and what was handed out, never a key.
func TestSecurityEventsKeys(t *testing.T) {
	rec := &securityRecorder{}
	s := startSKSServer(t, newKeyService(t), []server.Option{server.WithSecurityObserver(rec, server.SecurityObserverOptions{})}, nil)
	alice := connect(t, s.url, basic256Sha256, signAndEncrypt, "alice")
	require.Equal(t, ua.StatusOK, call(t, alice, pubSubID, getKeysID, "sg1", uint32(0), uint32(2)).StatusCode)
	require.Equal(t, ua.StatusBadNotFound, call(t, alice, pubSubID, getKeysID, "nope", uint32(0), uint32(0)).StatusCode)

	keys := func(st ua.StatusCode) func(server.SecurityEvent) bool {
		return func(e server.SecurityEvent) bool { return e.Service == "GetSecurityKeys" && e.Status == st }
	}
	got := rec.wait(t, server.SecurityApplication, keys(ua.StatusOK))
	require.Equal(t, map[string]string{
		"SecurityGroupId": "sg1", "IdentityType": ua.UserTokenTypeUserName.String(), "FirstTokenId": "1", "KeyCount": "3",
	}, got.Detail)
	require.NotZero(t, got.Keys.Session)
	refused := rec.wait(t, server.SecurityApplication, keys(ua.StatusBadNotFound))
	require.Equal(t, "nope", refused.Detail["SecurityGroupId"])
	require.NotContains(t, refused.Detail, "KeyCount")
}
