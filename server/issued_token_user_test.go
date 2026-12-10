// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// jwt is a JWT with the claims; nothing here checks its signature.
func jwt(claims string) []byte {
	e := base64.RawURLEncoding.EncodeToString
	return []byte(e([]byte(`{"alg":"RS256"}`)) + "." + e([]byte(claims)) + ".sig")
}

func TestIssuedUserOf(t *testing.T) {
	tok := func(data []byte) ua.IdentityToken { return &ua.IssuedIdentityToken{TokenData: data} }
	ctx := context.Background()

	// Without an owner and without a JWT policy only the same token is of the
	// same user.
	srv := newTestServer()
	a := srv.issuedUserOf(ctx, tok(jwt(`{"sub":"alice"}`)))
	require.Empty(t, a.id)
	require.True(t, a.same(srv.issuedUserOf(ctx, tok(jwt(`{"sub":"alice"}`)))))
	require.False(t, a.same(srv.issuedUserOf(ctx, tok(jwt(`{"sub":"alice","exp":2}`)))))
	none := srv.issuedUserOf(ctx, tok(nil))
	require.False(t, none.same(srv.issuedUserOf(ctx, tok(nil))))
	require.Equal(t, issuedUser{}, srv.issuedUserOf(ctx, &ua.UserNameIdentityToken{UserName: "x"}))

	// The owner of a JWT is iss and sub (Part 5 §6.4.3).
	srv.cfg.issuedTokenType = IssuedTokenTypeJWT
	a = srv.issuedUserOf(ctx, tok(jwt(`{"iss":"urn:as/","sub":"alice","exp":1}`)))
	require.Equal(t, "urn:as/alice", a.id)
	require.True(t, a.same(srv.issuedUserOf(ctx, tok(jwt(`{"iss":"urn:as/","sub":"alice","exp":2}`)))))
	for _, other := range []string{
		`{"iss":"urn:as/","sub":"bob"}`, `{"iss":"urn:as2/","sub":"alice"}`, `{"sub":"urn:as/alice"}`,
		`{"iss":"urn:as","sub":"/alice"}`, `{"iss":"urn:as/","sub":"bob","SUB":"alice"}`,
		`{"iss":"urn:as/"}`, `{"iss":"urn:as/","sub":7}`, `no claims`,
	} {
		require.False(t, a.same(srv.issuedUserOf(ctx, tok(jwt(other)))), other)
	}
	require.Equal(t, "alice", srv.issuedUserOf(ctx, tok(jwt(`{"sub":"alice"}`))).id)
	require.Empty(t, srv.issuedUserOf(ctx, tok([]byte("opaque"))).id)
	require.True(t, strings.HasPrefix(srv.issuedUserOf(ctx, tok([]byte("opaque"))).key, "token:"))

	// The application knows better.
	require.NoError(t, WithIssuedTokenOwner(func(tok *ua.IssuedIdentityToken) string {
		owner, _, _ := strings.Cut(string(tok.TokenData), "#")
		return owner
	})(srv.cfg))
	a = srv.issuedUserOf(ctx, tok([]byte("alice#1")))
	require.Equal(t, "alice", a.id)
	require.True(t, a.same(srv.issuedUserOf(ctx, tok([]byte("alice#2")))))
	require.False(t, a.same(srv.issuedUserOf(ctx, tok([]byte("bob#2")))))
	require.Empty(t, srv.issuedUserOf(ctx, tok([]byte("#2"))).id, "an owner the application does not know")
}

// TestIssuedTokenMovesSession: a session moves to another SecureChannel with
// "a UserIdentityToken that contains the same ClientUserId" (Part 4 §5.7.3.1)
// only, and its subscriptions to a session "operating on behalf of the same
// non-ANONYMOUS ClientUserId" (§5.14.7.1) only.
//
// Regression: any two issued tokens were the same user.
func TestIssuedTokenMovesSession(t *testing.T) {
	srv := newTestServer()
	srv.cfg.issuedTokenType = IssuedTokenTypeJWT
	srv.cfg.issuedTokenValidator = func(*ua.IssuedIdentityToken) error { return nil }
	offerTokens(srv, ua.SecurityPolicyURINone, ua.MessageSecurityModeNone, ua.UserTokenTypeIssuedToken)
	svc := &SessionService{srv: srv}
	ctx := context.Background()

	create := func(sc *uasc.SecureChannel) *ua.NodeID {
		resp, err := svc.CreateSession(ctx, sc, &ua.CreateSessionRequest{
			RequestHeader: reqHeader(), EndpointURL: "opc.tcp://localhost:4840", RequestedSessionTimeout: 5000, ClientNonce: make([]byte, 32),
		}, 1)
		require.NoError(t, err)
		return resp.(*ua.CreateSessionResponse).AuthenticationToken
	}
	activate := func(sc *uasc.SecureChannel, token *ua.NodeID, user string, exp int) error {
		_, err := svc.ActivateSession(ctx, sc, &ua.ActivateSessionRequest{
			RequestHeader:   &ua.RequestHeader{AuthenticationToken: token},
			ClientSignature: &ua.SignatureData{},
			UserIdentityToken: ua.NewExtensionObject(&ua.IssuedIdentityToken{
				TokenData: jwt(fmt.Sprintf(`{"iss":"urn:as#","sub":%q,"exp":%d}`, user, int64(4102444800)+int64(exp))),
			}),
		}, 2)
		return err
	}

	scA, scB := scNone(), scNone()
	token := create(scA)
	require.NoError(t, activate(scA, token, "alice", 1))
	sess := srv.sb.Session(token)
	require.Equal(t, "urn:as#alice", sess.clientUserID())

	require.ErrorIs(t, activate(scB, token, "mallory", 1), ua.StatusBadIdentityChangeNotSupported)
	require.True(t, sess.boundTo(scA))
	require.Equal(t, "urn:as#alice", sess.clientUserID())
	require.NoError(t, activate(scB, token, "alice", 2), "a refreshed token of the same user")
	require.True(t, sess.boundTo(scB))

	// The subscriptions of the session.
	mallory, alice := create(scA), create(scA)
	require.NoError(t, activate(scA, mallory, "mallory", 1))
	require.NoError(t, activate(scA, alice, "alice", 3))
	require.False(t, sameUser(sess, srv.sb.Session(mallory)))
	require.True(t, sameUser(sess, srv.sb.Session(alice)))

	// The audit events and the diagnostics name the owner.
	require.Equal(t, "urn:as#alice", historyUser(sess))
	cctx := new(Server).withMethodCaller(ctx, sess, scB)
	require.Equal(t, "urn:as#alice", clientUserID(cctx))
	srv.diag.activated(scB, sess, &ua.ActivateSessionRequest{})
	require.Equal(t, "urn:as#alice", sess.diag.userID)

	// The user may change on the channel of the session.
	require.NoError(t, activate(scB, token, "mallory", 4))
	require.Equal(t, "urn:as#mallory", sess.clientUserID())
}
