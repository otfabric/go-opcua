// SPDX-License-Identifier: MIT

package opcua

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	goerrors "github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// TestUserTokenPolicyFor: the UserTokenPolicy of an identity is one of an
// endpoint with the security and the transport of the channel.
func TestUserTokenPolicyFor(t *testing.T) {
	c, err := NewClient("opc.https://localhost:4843", InsecureNoSecurity(), TransportProfile(ua.TransportProfileHTTPS))
	require.NoError(t, err)
	sc := uasc.NewCryptoChannel(&uasc.Config{SecurityPolicyURI: ua.SecurityPolicyURINone, SecurityMode: ua.MessageSecurityModeNone})
	ep := func(profile, uri string, policies ...*ua.UserTokenPolicy) *ua.EndpointDescription {
		return &ua.EndpointDescription{
			TransportProfileURI: profile, SecurityPolicyURI: uri, SecurityMode: ua.MessageSecurityModeNone, UserIdentityTokens: policies,
		}
	}
	policy := func(id string, kind ua.UserTokenType) *ua.UserTokenPolicy {
		return &ua.UserTokenPolicy{PolicyID: id, TokenType: kind}
	}
	const user, anonymous = ua.UserTokenTypeUserName, ua.UserTokenTypeAnonymous
	endpoints := []*ua.EndpointDescription{
		nil,
		ep(ua.TransportProfileUATCP, ua.SecurityPolicyURINone, policy("tcp", user)),
		ep(ua.TransportProfileHTTPS, ua.SecurityPolicyURIBasic256Sha256, policy("secure", user)),
		ep(ua.TransportProfileHTTPS, ua.SecurityPolicyURINone, nil, policy("anonymous", anonymous)),
		ep("", ua.SecurityPolicyURINone, nil, policy("first", user), policy("second", user)),
	}
	for _, tc := range []struct {
		kind     ua.UserTokenType
		id, want string
	}{
		{user, "", "first"},
		{user, "second", "second"},
		{user, "tcp", ""},
		{user, "anonymous", ""},
		{anonymous, "", "anonymous"},
		{ua.UserTokenTypeCertificate, "", ""},
	} {
		got := c.userTokenPolicyFor(sc, endpoints, tc.kind, tc.id)
		if tc.want == "" {
			require.Nil(t, got)
			continue
		}
		require.NotNil(t, got)
		require.Equal(t, tc.want, got.PolicyID)
	}
}

// TestCreateSessionForFails: no session, whatever the identity.
func TestCreateSessionForFails(t *testing.T) {
	c, err := NewClient("opc.tcp://localhost:4840", InsecureNoSecurity())
	require.NoError(t, err)
	for _, user := range []*sessionUser{nil, {cfg: &uasc.SessionConfig{}}} {
		s, err := c.createSessionFor(context.Background(), user)
		require.ErrorIs(t, err, ua.StatusBadServerNotConnected)
		require.Nil(t, s)
	}
}

// TestActivateSessionNotSent: an identity that cannot be protected is not
// sent, and the session has the identity it had.
func TestActivateSessionNotSent(t *testing.T) {
	p, err := testpki.Get()
	require.NoError(t, err)
	for _, tc := range []struct {
		name   string
		key    bool // the channel has the key of its certificate
		policy string
		err    string
	}{
		{"no signature", false, ua.SecurityPolicyURINone, "create session signature"},
		{"clear password", true, ua.SecurityPolicyURINone, "policy is None"},
		{"no ephemeral key", true, ua.SecurityPolicyURIECCNistP256, "ephemeral key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := NewClient("opc.tcp://localhost:4840", InsecureNoSecurity())
			require.NoError(t, err)
			cfg := &uasc.Config{
				SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256, SecurityMode: ua.MessageSecurityModeSign,
				Certificate: p.ClientCert, RemoteCertificate: p.ServerCert,
			}
			if tc.key {
				cfg.LocalKey = p.ClientKey
			}
			c.setSecureChannel(uasc.NewCryptoChannel(cfg))
			s := &Session{serverCertificate: p.ServerCert, serverNonce: make([]byte, 32), cfg: &uasc.SessionConfig{}}
			to := &sessionUser{cfg: &uasc.SessionConfig{
				UserIdentityToken: &ua.UserNameIdentityToken{UserName: "alice"}, AuthPassword: "secret", AuthPolicyURI: tc.policy,
			}}
			outcome, err := c.sendActivateSession(context.Background(), s, activation{to: to, renewal: true})
			require.ErrorContains(t, err, tc.err)
			require.Equal(t, activationNotSent, outcome)
			require.Nil(t, s.user.Load())
			if tc.policy == ua.SecurityPolicyURINone && tc.key {
				require.ErrorIs(t, err, goerrors.ErrInvalidSecurityConfig)
			}
		})
	}
}
