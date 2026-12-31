// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// auditServices returns a server that audits, with a session of the user
// alice on the channel sc, and a function that serves a request and returns
// the audit events of the type and source given that it caused.
func auditServices(t *testing.T) (srv *Server, sess *session, serve func(req ua.Request, typ uint32, source string) []*HistoricalEvent) {
	t.Helper()
	srv, _, audits := auditTestServer(t)
	reinitHandlers(t, srv)
	sc := scNone()
	sess = srv.sb.NewSession()
	sess.channel.Store(sc)
	sess.activated.Store(true)
	sess.setIdentity(&ua.UserNameIdentityToken{UserName: "alice"}, issuedUser{}, time.Time{}, func() {})
	return srv, sess, func(req ua.Request, typ uint32, source string) []*HistoricalEvent {
		t.Helper()
		srv.serve(context.Background(), sc, 1, req)
		var out []*HistoricalEvent
		for _, ev := range audits(typ) {
			if fieldOf(ev, "SourceName") == source {
				out = append(out, ev)
			}
		}
		return out
	}
}

// requireAudit checks the fields of AuditEventType, AuditSecurityEventType
// and AuditSessionEventType (OPC 10000-5 §6.4.3, §6.4.4, §6.4.7).
func requireAudit(t *testing.T, ev *HistoricalEvent, st ua.StatusCode, sess *session, source *ua.NodeID) {
	t.Helper()
	require.Equal(t, !isBad(st), fieldOf(ev, "Status"))
	require.Equal(t, st, fieldOf(ev, "StatusCodeId"))
	require.Equal(t, "entry", fieldOf(ev, "ClientAuditEntryId"))
	require.Equal(t, source, fieldOf(ev, "SourceNode"))
	if sess == nil {
		require.Nil(t, fieldOf(ev, "SessionId"))
		require.Empty(t, fieldOf(ev, "ClientUserId"))
	} else {
		require.Equal(t, sess.ID, fieldOf(ev, "SessionId"))
		require.Equal(t, "alice", fieldOf(ev, "ClientUserId"))
	}
	if isBad(st) {
		require.Contains(t, fieldOf(ev, "Message").(*ua.LocalizedText).Text, st.Error(), "why it failed")
	}
}

func auditHeader(sess *session) *ua.RequestHeader {
	h := reqHeader()
	h.AuditEntryID = "entry"
	if sess != nil {
		h.AuthenticationToken = sess.AuthTokenID
	}
	return h
}

// TestAudit_TransferSubscriptions: "The TransferSubscriptions Service shall
// generate an audit Event of type AuditSessionEventType or subtypes of it for
// both successful and failed Service invocations" (OPC 10000-4 §6.5.10), with
// the SessionDiagnostics Object as SourceNode (OPC 10000-5 §6.4.7).
func TestAudit_TransferSubscriptions(t *testing.T) {
	const source = "Session/TransferSubscriptions"
	srv, sess, serve := auditServices(t)
	server := ua.NewNumericNodeID(0, id.Server)
	transfer := func(sess *session, ids ...uint32) []*HistoricalEvent {
		return serve(&ua.TransferSubscriptionsRequest{RequestHeader: auditHeader(sess), SubscriptionIDs: ids}, id.AuditSessionEventType, source)
	}

	from := srv.sb.NewSession()
	from.setIdentity(&ua.UserNameIdentityToken{UserName: "alice"}, issuedUser{}, time.Time{}, func() {})
	sub := NewSubscription()
	sub.ID, sub.srv = 7, srv.SubscriptionService
	sub.Session, sub.Channel = from, scNone()
	srv.SubscriptionService.Subs[7] = sub

	evs := transfer(sess, 7)
	require.Len(t, evs, 1)
	requireAudit(t, evs[0], ua.StatusOK, sess, sess.ID)

	// A Subscription that is not transferred is a failure.
	evs = transfer(sess, 7, 8, 9)
	require.Len(t, evs, 1)
	requireAudit(t, evs[0], ua.StatusBadNothingToDo, sess, sess.ID)
	require.Contains(t, fieldOf(evs[0], "Message").(*ua.LocalizedText).Text, "subscription 7")
	require.Contains(t, fieldOf(evs[0], "Message").(*ua.LocalizedText).Text, "the first of 3 failures, of 3 subscriptions")

	// A request of no session.
	evs = transfer(nil, 7)
	require.Len(t, evs, 1)
	requireAudit(t, evs[0], ua.StatusBadSessionIDInvalid, nil, server)

	// Results an application handler left out.
	st := ua.StatusBadInternalError
	ev := srv.transferAuditEvent(sess, &ua.TransferSubscriptionsRequest{RequestHeader: auditHeader(sess), SubscriptionIDs: []uint32{1, 2}},
		&ua.TransferSubscriptionsResponse{Results: []*ua.TransferResult{nil}}, ua.StatusOK)
	require.Equal(t, st, ev.Fields["StatusCodeId"].Value())

	srv.SetAuditing(false)
	require.Empty(t, transfer(sess, 8))
}

// TestAudit_Cancel: every Cancel reports an AuditCancelEventType (OPC 10000-4
// §6.5.6, OPC 10000-5 §6.4.11).
func TestAudit_Cancel(t *testing.T) {
	srv, sess, serve := auditServices(t)
	server := ua.NewNumericNodeID(0, id.Server)
	cancel := func(sess *session) []*HistoricalEvent {
		return serve(&ua.CancelRequest{RequestHeader: auditHeader(sess), RequestHandle: 42}, id.AuditCancelEventType, "Session/Cancel")
	}
	evs := cancel(sess)
	require.Len(t, evs, 1)
	requireAudit(t, evs[0], ua.StatusOK, sess, server)
	require.Equal(t, uint32(42), fieldOf(evs[0], "RequestHandle"))

	evs = cancel(nil)
	require.Len(t, evs, 1)
	requireAudit(t, evs[0], ua.StatusBadSessionIDInvalid, nil, server)

	srv.SetAuditing(false)
	require.Empty(t, cancel(sess))
}

// TestAudit_Panic: a request whose handler panicked is a failed one
// (OPC 10000-4 §6.5.6, §6.5.7, §6.5.8).
func TestAudit_Panic(t *testing.T) {
	srv, sess, serve := auditServices(t)
	boom := func(context.Context, *uasc.SecureChannel, ua.Request, uint32) (ua.Response, error) { panic("boom") }
	srv.handlers[id.CancelRequestEncodingDefaultBinary] = boom
	srv.handlers[id.WriteRequestEncodingDefaultBinary] = boom

	evs := serve(&ua.CancelRequest{RequestHeader: auditHeader(sess)}, id.AuditCancelEventType, "Session/Cancel")
	require.Len(t, evs, 1)
	requireAudit(t, evs[0], ua.StatusBadInternalError, sess, ua.NewNumericNodeID(0, id.Server))
	evs = serve(&ua.WriteRequest{RequestHeader: auditHeader(sess)}, id.AuditWriteUpdateEventType, "Attribute/Write")
	require.Len(t, evs, 1)
	require.Equal(t, false, fieldOf(evs[0], "Status"))

	// A panic in the audit too.
	stopped := ""
	srv.cfg.testStop = func(what string, _ *ua.NodeID) { stopped = what; panic(what) }
	require.NotPanics(t, func() { srv.auditPanicked(nil, nil, &ua.CreateSessionRequest{}, &certReport{}) })
	require.Equal(t, "audit of a panic", stopped)
}

// TestRegisterServer_AuditEntries: RegisterServer "shall generate audit
// entries for all new registrations and for failed Service invocations. These
// audit entries shall include the Server URI, Server names, Discovery URIs
// and isOnline status" (OPC 10000-4 §6.5.4); they are log entries (§6.5.1).
func TestRegisterServer_AuditEntries(t *testing.T) {
	var logs bytes.Buffer
	srv := discoveryServer(t, WithLocalDiscoveryServer(LDSAllowInsecureRegistration()),
		SetLogger(slog.New(callback.SyncHandler{Handler: slog.NewTextHandler(&logs, nil)})))
	svc := &DiscoveryService{srv: srv}
	register := func(rs *ua.RegisteredServer) string {
		logs.Reset()
		_, err := svc.RegisterServer(context.Background(), nil, &ua.RegisterServerRequest{RequestHeader: auditHeader(nil), Server: rs}, 1)
		require.NoError(t, err)
		return logs.String()
	}
	rs := regServer("urn:test:a")
	entry := []string{"server_uri=urn:test:a", "server_names=", rs.ServerNames[0].Text, rs.DiscoveryURLs[0]}

	got := register(rs)
	for _, want := range append(entry, "server registered", "is_online=true") {
		require.Contains(t, got, want)
	}
	require.NotContains(t, register(rs), "register", "no change, no entry")

	off := *rs
	off.IsOnline = false
	got = register(&off)
	for _, want := range append(entry, "server unregistered", "is_online=false") {
		require.Contains(t, got, want)
	}

	bad := *rs
	bad.DiscoveryURLs = []string{rs.DiscoveryURLs[0], strings.Repeat("x", 5000), ""}
	bad.ServerNames = append([]*ua.LocalizedText{nil}, rs.ServerNames...)
	got = register(&bad)
	for _, want := range append(entry, "server registration refused", "is_online=true", "audit_entry_id=entry", "StatusBadDiscoveryURLMissing") {
		require.Contains(t, got, want)
	}
	require.Less(t, len(got), 3000, "what an unknown client sends is cut")

	logs.Reset()
	_, err := svc.RegisterServer2(context.Background(), nil, &ua.RegisterServer2Request{RequestHeader: auditHeader(nil)}, 1)
	require.NoError(t, err)
	require.Contains(t, logs.String(), "server registration refused")
}
