// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// otherToken is an identity token of a type the server does not know.
type otherToken struct{}

func (otherToken) SetPolicyID(string) {}

// TestGrantedRoles: the mandatory roles depend on what was authenticated
// alone (OPC 10000-3 §4.9.1); the RoleMapper and the managed RoleSet add
// others, each once.
func TestGrantedRoles(t *testing.T) {
	t.Parallel()
	custom := ua.NewNumericNodeID(1, 99)
	s := newTestServer()
	sess := s.sb.NewSession()
	user := &ua.UserNameIdentityToken{UserName: "alice"}

	mapped := []*ua.NodeID{custom, nil, ua.RoleTrustedApplication.NodeID(), ua.RoleAuthenticatedUser.NodeID(), custom}
	s.cfg.roleMapper = func(ua.IdentityToken) []*ua.NodeID { return mapped }
	s.grantRoles(nil, sess, &ua.AnonymousIdentityToken{})
	require.Equal(t, []string{"ns=1;i=99", "i=15644"}, nodeStrings(sess.currentRoles()), "no user, no trusted application")
	s.grantRoles(nil, sess, user)
	require.Equal(t, []string{"ns=1;i=99", "i=15656", "i=15644"}, nodeStrings(sess.currentRoles()))
	mapped[0] = ua.RoleSecurityAdmin.NodeID()
	require.Equal(t, []string{"ns=1;i=99", "i=15656", "i=15644"}, nodeStrings(s.grantedRoles(sess.mappedRoles, sess.roleFacts)),
		"the slice stays that of the RoleMapper")

	s.cfg.roleMapper = func(ua.IdentityToken) []*ua.NodeID { return nil }
	for _, tok := range []ua.IdentityToken{nil, &ua.AnonymousIdentityToken{}, otherToken{}} {
		s.grantRoles(nil, sess, tok)
		require.Equal(t, []string{"i=15644"}, nodeStrings(sess.currentRoles()), "%T", tok)
	}
	for _, tok := range []ua.IdentityToken{user, &ua.X509IdentityToken{}, &ua.IssuedIdentityToken{}} {
		s.grantRoles(nil, sess, tok)
		require.Equal(t, []string{"i=15644", "i=15656"}, nodeStrings(sess.currentRoles()), "%T", tok)
	}

	// A session without a user keeps the mandatory roles when a role changes.
	m := newRoleSetTestServer(t, RoleManagement{}, WithRoleMapper(func(ua.IdentityToken) []*ua.NodeID { return nil }))
	sess = m.sb.NewSession()
	m.grantRoles(nil, sess, &ua.AnonymousIdentityToken{})
	require.NoError(t, m.RoleSet().AddIdentity(ua.RoleObserver.NodeID(), &ua.IdentityMappingRuleType{CriteriaType: ua.IdentityCriteriaTypeAnonymous}))
	require.Equal(t, []string{"i=15644", "i=15668"}, nodeStrings(sess.currentRoles()))
}

// TestTrustedClient: the TrustedApplication role needs the successful
// validation of the certificate of the session, which is that of its channel,
// on a channel that is at least signed. That the server has a validator, or
// that the user has a certificate, does not do.
func TestTrustedClient(t *testing.T) {
	t.Parallel()
	p := pushPKI(t)
	s, err := New(InsecureNoSecurity(), EndPoint("localhost", 0), WithClientCertificateValidator(func([]byte) error { return nil }))
	require.NoError(t, err)
	channel := func(mode ua.MessageSecurityMode, cert []byte) *uasc.SecureChannel {
		return uasc.NewCryptoChannel(&uasc.Config{SecurityMode: mode, SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256, RemoteCertificate: cert})
	}
	sign, encrypt := ua.MessageSecurityModeSign, ua.MessageSecurityModeSignAndEncrypt
	https := channel(sign, nil)
	s.hs = &httpsServer{vc: &virtualChannels{channels: map[string]*virtualChannel{ua.SecurityPolicyURIBasic256Sha256: {sc: https}}}}
	chain := slices.Concat(p.IssuedCert, p.CACert)

	for name, tc := range map[string]struct {
		sc      *uasc.SecureChannel
		cert    []byte
		refused bool // the validation did not accept cert
		want    bool
	}{
		"sign":                  {sc: channel(sign, p.ClientCert), cert: p.ClientCert, want: true},
		"sign and encrypt":      {sc: channel(encrypt, p.ClientCert), cert: p.ClientCert, want: true},
		"with its issuers":      {sc: channel(sign, chain), cert: p.IssuedCert, want: true},
		"https":                 {sc: https, cert: p.ClientCert, want: true},
		"not validated":         {sc: channel(sign, p.ClientCert), cert: p.ClientCert, refused: true},
		"https, not validated":  {sc: https, cert: p.ClientCert, refused: true},
		"not signed":            {sc: channel(ua.MessageSecurityModeNone, p.ClientCert), cert: p.ClientCert},
		"no channel":            {cert: p.ClientCert},
		"no certificate":        {sc: channel(sign, p.ClientCert)},
		"not a certificate":     {sc: channel(sign, p.ClientCert), cert: []byte{1}},
		"another one":           {sc: channel(sign, p.ClientCert), cert: p.IssuedCert},
		"a channel without one": {sc: channel(sign, nil), cert: p.ClientCert},
	} {
		sess := s.sb.NewSession()
		sess.remoteCertificate, sess.clientTrusted = tc.cert, !tc.refused
		s.grantRoles(tc.sc, sess, &ua.X509IdentityToken{CertificateData: p.UserCert})
		want := []string{"i=15644", "i=15656"}
		if tc.want {
			want = append(want, "i=18625")
		}
		require.Equal(t, want, nodeStrings(sess.currentRoles()), name)
	}
}

// TestActivateSession_Roles: each ActivateSession grants the roles of its
// identity, and one that is refused leaves those of the session.
func TestActivateSession_Roles(t *testing.T) {
	t.Parallel()
	srv := newTestServer()
	srv.cfg.usernameValidator = func(_, pass string) error {
		if pass != "a" {
			return ua.StatusBadUserAccessDenied
		}
		return nil
	}
	srv.cfg.roleMapper = func(tok ua.IdentityToken) []*ua.NodeID {
		if u, ok := tok.(*ua.UserNameIdentityToken); ok && u.UserName == "olivia" {
			return []*ua.NodeID{ua.RoleOperator.NodeID()}
		}
		return nil
	}
	offerTokens(srv, ua.SecurityPolicyURINone, ua.MessageSecurityModeNone, ua.UserTokenTypeUserName, ua.UserTokenTypeAnonymous)
	svc, sc, ctx := &SessionService{srv: srv}, scNone(), context.Background()
	resp, err := svc.CreateSession(ctx, sc, &ua.CreateSessionRequest{
		RequestHeader: reqHeader(), EndpointURL: "opc.tcp://localhost:4840", RequestedSessionTimeout: 5000, ClientNonce: []byte("n"),
	}, 1)
	require.NoError(t, err)
	token := resp.(*ua.CreateSessionResponse).AuthenticationToken
	activate := func(identity any) error {
		_, err := svc.ActivateSession(ctx, sc, &ua.ActivateSessionRequest{
			RequestHeader:     &ua.RequestHeader{RequestHandle: 2, AuthenticationToken: token},
			ClientSignature:   &ua.SignatureData{},
			UserIdentityToken: ua.NewExtensionObject(identity),
		}, 2)
		return err
	}
	user := func(name, pass string) any { return &ua.UserNameIdentityToken{UserName: name, Password: []byte(pass)} }
	roles := func() []string { return nodeStrings(srv.sb.Session(token).handle().Roles()) }

	require.Empty(t, roles(), "not activated")
	require.NoError(t, activate(&ua.AnonymousIdentityToken{}))
	require.Equal(t, []string{"i=15644"}, roles())
	require.NoError(t, activate(user("olivia", "a")))
	require.Equal(t, []string{"i=15680", "i=15644", "i=15656"}, roles())
	require.Error(t, activate(user("bob", "wrong")))
	require.Equal(t, []string{"i=15680", "i=15644", "i=15656"}, roles(), "refused")
	require.NoError(t, activate(user("bob", "a")))
	require.Equal(t, []string{"i=15644", "i=15656"}, roles())
	require.NoError(t, activate(nil))
	require.Equal(t, []string{"i=15644"}, roles())
}
