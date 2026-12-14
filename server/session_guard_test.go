// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// guardSession creates a session on sc and returns its token.
func guardSession(t *testing.T, svc *SessionService, sc *uasc.SecureChannel) *ua.NodeID {
	t.Helper()
	resp, err := svc.CreateSession(context.Background(), sc, &ua.CreateSessionRequest{
		RequestHeader: reqHeader(), EndpointURL: "opc.tcp://localhost:4840", RequestedSessionTimeout: 60000, ClientNonce: make([]byte, 32),
	}, 1)
	require.NoError(t, err)
	return resp.(*ua.CreateSessionResponse).AuthenticationToken
}

func guardActivate(svc *SessionService, sc *uasc.SecureChannel, token *ua.NodeID, pass string) error {
	ctx := context.WithValue(context.Background(), secureChannelIDKey{}, uint32(9))
	_, err := svc.ActivateSession(ctx, sc, &ua.ActivateSessionRequest{
		RequestHeader: &ua.RequestHeader{AuthenticationToken: token}, ClientSignature: &ua.SignatureData{},
		UserIdentityToken: ua.NewExtensionObject(&ua.UserNameIdentityToken{UserName: "alice", Password: []byte(pass)}),
	}, 2)
	return err
}

func guardServer() (*Server, *SessionService) {
	srv := newTestServer()
	srv.cfg.usernameValidator = func(_, pass string) error {
		if pass != "secret" {
			return errors.New("no")
		}
		return nil
	}
	offerTokens(srv, ua.SecurityPolicyURINone, ua.MessageSecurityModeNone, ua.UserTokenTypeUserName)
	return srv, &SessionService{srv: srv}
}

// TestSessionKeptAliveByItsChannel: a request on a channel the session is not
// on does not keep the session alive, nor does it move it. An ActivateSession
// that succeeds moves it.
func TestSessionKeptAliveByItsChannel(t *testing.T) {
	t.Parallel()
	srv, svc := guardServer()
	scA, scB := scNone(), scNone()
	token := guardSession(t, svc, scA)
	require.NoError(t, guardActivate(svc, scA, token, "secret"))
	sess := srv.sb.peek(token)
	idleFor := func(d time.Duration) { sess.lastActivity.Store(int64(time.Now().Add(-d).Sub(monoEpoch))) }
	idle := func() bool { return sess.idle(time.Now()) > 10*time.Second }

	sess.channelID.Store(8)
	idleFor(20 * time.Second)
	srv.sb.touchToken(token, scB)
	require.True(t, idle())
	_, st := srv.checkSession(scB, &ua.ReadRequest{RequestHeader: &ua.RequestHeader{AuthenticationToken: token}})
	require.Equal(t, ua.StatusBadSecureChannelIDInvalid, st)
	require.True(t, idle())
	require.Error(t, guardActivate(svc, scB, token, "wrong"))
	require.True(t, idle())
	require.EqualValues(t, 8, sess.channelID.Load())

	srv.sb.touchToken(token, scA)
	require.False(t, idle())
	idleFor(20 * time.Second)
	require.NoError(t, guardActivate(svc, scB, token, "secret"))
	require.False(t, idle())
	require.EqualValues(t, 9, sess.channelID.Load())

	idleFor(2 * time.Minute)
	require.Nil(t, srv.sb.alive(token))
	require.ErrorIs(t, guardActivate(svc, scB, token, "secret"), ua.StatusBadSessionIDInvalid)
}

// TestFailedActivations: the server closes a session whose user was refused
// too many times in a row.
func TestFailedActivations(t *testing.T) {
	t.Parallel()
	srv, svc := guardServer()
	sc := scNone()
	token := guardSession(t, svc, sc)
	fail := func(n int) {
		for range n {
			require.ErrorIs(t, guardActivate(svc, sc, token, "wrong"), ua.StatusBadUserAccessDenied)
		}
	}
	fail(maxFailedActivations - 1)
	require.NoError(t, guardActivate(svc, sc, token, "secret"))
	require.Zero(t, srv.ServerDiagnosticsSummary().SessionAbortCount)
	fail(maxFailedActivations)
	require.Nil(t, srv.sb.peek(token))
	require.ErrorIs(t, guardActivate(svc, sc, token, "secret"), ua.StatusBadSessionIDInvalid)
	// "closed due to errors" (Part 5 §12.9).
	require.Equal(t, uint32(1), srv.ServerDiagnosticsSummary().SessionAbortCount)

	// Not while diagnostics are disabled, nor without them.
	srv.SetServerDiagnosticsEnabled(false)
	token = guardSession(t, svc, sc)
	fail(maxFailedActivations)
	require.Nil(t, srv.sb.peek(token))
	srv.SetServerDiagnosticsEnabled(true)
	require.Zero(t, srv.ServerDiagnosticsSummary().SessionAbortCount, "enabling resets")
	(*serverDiagnostics)(nil).sessionAborted()
}

// TestCreateSession_RefusedMakesNoRoom: a full server closes no session for a
// client whose certificate it refuses.
func TestCreateSession_RefusedMakesNoRoom(t *testing.T) {
	t.Parallel()
	p := pushPKI(t)
	srv, _, _ := auditTestServer(t, WithClientTrustList(caList(p, false)), WithMaxSessions(1))
	reinitHandlers(t, srv)
	abandoned := guardSession(t, &SessionService{srv: srv}, scNone())
	srv.sb.peek(abandoned).channelID.Store(12345) // not open
	sc := uasc.NewCryptoChannel(&uasc.Config{
		SecurityMode: ua.MessageSecurityModeSignAndEncrypt, SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256,
		RemoteCertificate: p.IssuedCert,
	})
	resp := srv.serve(context.Background(), sc, 1, &ua.CreateSessionRequest{
		RequestHeader: auditHeader(nil), EndpointURL: "opc.tcp://localhost:4840", ClientCertificate: p.IssuedCert,
		ClientDescription: &ua.ApplicationDescription{ApplicationURI: testpki.ClientAppURI}, ClientNonce: make([]byte, 32),
	})
	require.Equal(t, ua.StatusBadSecurityChecksFailed, resp.Header().ServiceResult)
	require.NotNil(t, srv.sb.peek(abandoned))
}
