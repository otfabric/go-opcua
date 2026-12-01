// SPDX-License-Identifier: MIT

package opcua

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

func TestVerifyServerEndpoints(t *testing.T) {
	sc := uasc.NewCryptoChannel(&uasc.Config{
		SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256,
		SecurityMode:      ua.MessageSecurityModeSign,
	})
	ep := func() *ua.EndpointDescription {
		return &ua.EndpointDescription{
			EndpointURL:         "opc.tcp://a:4840",
			Server:              &ua.ApplicationDescription{ApplicationURI: "urn:s"},
			SecurityPolicyURI:   ua.SecurityPolicyURIBasic256Sha256,
			SecurityMode:        ua.MessageSecurityModeSign,
			SecurityLevel:       3,
			TransportProfileURI: ua.TransportProfileUATCP,
			UserIdentityTokens: []*ua.UserTokenPolicy{
				{PolicyID: "anonymous", TokenType: ua.UserTokenTypeAnonymous},
				{PolicyID: "username", TokenType: ua.UserTokenTypeUserName},
			},
		}
	}
	srv := ep()
	srv.EndpointURL = "opc.tcp://b:4840" // the URL is not compared
	srv.UserIdentityTokens = []*ua.UserTokenPolicy{srv.UserIdentityTokens[1], srv.UserIdentityTokens[0]}
	other := ep()
	other.SecurityMode = ua.MessageSecurityModeSignAndEncrypt
	servers := []*ua.EndpointDescription{nil, other, srv}

	require.NoError(t, verifyServerEndpoints(nil, sc, servers), "no endpoint selected")
	require.NoError(t, verifyServerEndpoints(ep(), nil, servers), "no channel")
	require.NoError(t, verifyServerEndpoints(ep(), sc, servers))
	require.NoError(t, verifyServerEndpoints(other, sc, nil), "channel uses other security than the endpoint")

	for name, change := range map[string]func(*ua.EndpointDescription){
		"application uri": func(e *ua.EndpointDescription) { e.Server.ApplicationURI = "urn:x" },
		"security level":  func(e *ua.EndpointDescription) { e.SecurityLevel = 9 },
		"transport":       func(e *ua.EndpointDescription) { e.TransportProfileURI = ua.TransportProfileHTTPS },
		"token count":     func(e *ua.EndpointDescription) { e.UserIdentityTokens = e.UserIdentityTokens[:1] },
		"token policy uri": func(e *ua.EndpointDescription) {
			e.UserIdentityTokens[1] = &ua.UserTokenPolicy{PolicyID: "username", TokenType: ua.UserTokenTypeUserName, SecurityPolicyURI: ua.SecurityPolicyURINone}
		},
		"nil token": func(e *ua.EndpointDescription) { e.UserIdentityTokens[1] = nil },
	} {
		e := ep()
		change(e)
		require.ErrorIs(t, verifyServerEndpoints(e, sc, servers), ua.StatusBadSecurityChecksFailed, name)
	}
	require.ErrorIs(t, verifyServerEndpoints(ep(), sc, nil), ua.StatusBadSecurityChecksFailed, "empty list")
}

// TestVerifyServerApplicationURI: "The Client shall check that the
// ApplicationUri specified in the Server Certificate matches the
// ApplicationUri provided in the EndpointDescription returned by the
// CreateSession response" (Part 4 §5.7.2.1).
func TestVerifyServerApplicationURI(t *testing.T) {
	p, err := testpki.Get()
	require.NoError(t, err)
	sc := uasc.NewCryptoChannel(&uasc.Config{
		SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256,
		SecurityMode:      ua.MessageSecurityModeSign,
	})
	ep := func(uri string, mode ua.MessageSecurityMode) *ua.EndpointDescription {
		return &ua.EndpointDescription{Server: &ua.ApplicationDescription{ApplicationURI: uri},
			SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256, SecurityMode: mode}
	}
	const sign, encrypt = ua.MessageSecurityModeSign, ua.MessageSecurityModeSignAndEncrypt
	none := uasc.NewCryptoChannel(&uasc.Config{SecurityPolicyURI: ua.SecurityPolicyURINone})
	for _, tc := range []struct {
		name string
		sc   *uasc.SecureChannel
		skip bool
		cert []byte
		eps  []*ua.EndpointDescription
		bad  bool
	}{
		{"match", sc, false, p.ServerCert, []*ua.EndpointDescription{nil, {}, ep("urn:x", encrypt), ep(testpki.ServerAppURI, sign)}, false},
		{"chain", sc, false, append(slices.Clip(p.IssuedCert), p.CACert...), []*ua.EndpointDescription{ep(testpki.ClientAppURI, sign)}, false},
		{"mismatch", sc, false, p.ServerCert, []*ua.EndpointDescription{ep(testpki.ServerAppURI, encrypt), ep("urn:x", sign)}, true},
		{"empty", sc, false, p.ServerCert, []*ua.EndpointDescription{ep("", sign)}, true},
		{"no certificate", sc, false, nil, []*ua.EndpointDescription{ep(testpki.ServerAppURI, sign)}, true},
		{"no such endpoint", sc, false, p.ServerCert, []*ua.EndpointDescription{ep("urn:x", encrypt)}, false},
		{"InsecureSkipVerify", sc, true, p.ServerCert, []*ua.EndpointDescription{ep("urn:x", sign)}, false},
		{"None", none, false, nil, nil, false},
	} {
		c := &Client{cfg: newConfig()}
		c.cfg.certValidator.insecureSkipVerify = tc.skip
		err := c.verifyServerApplicationURI(tc.sc, &ua.CreateSessionResponse{ServerCertificate: tc.cert, ServerEndpoints: tc.eps})
		if tc.bad {
			require.ErrorIs(t, err, ua.StatusBadCertificateURIInvalid, tc.name)
		} else {
			require.NoError(t, err, tc.name)
		}
	}
}

// TestCloseRefused: the monitor learns why the channel was closed, unless an
// error is pending that makes it reconnect anyway.
func TestCloseRefused(t *testing.T) {
	c, err := NewClient("opc.https://localhost:4843")
	require.NoError(t, err)
	channel := func() (*uasc.SecureChannel, chan error) {
		errs := make(chan error, 1)
		sc, err := uasc.NewHTTPSChannel("opc.https://localhost:4843", nil, c.cfg.sechan, errs)
		require.NoError(t, err)
		return sc, errs
	}
	sc, errs := channel()
	c.closeRefused(sc, ua.StatusBadCertificateUntrusted)
	<-sc.Disconnected()
	require.Empty(t, errs, "not the channel of the client yet")

	sc, errs = channel()
	c.recordPeer(sc, errs, false)
	for _, refused := range []error{ua.StatusBadCertificateUntrusted, ua.StatusBadCertificateRevoked} {
		c.closeRefused(sc, refused)
		<-sc.Disconnected()
	}
	require.Len(t, errs, 1)

	// A channel that was replaced meanwhile says nothing about the new one.
	next, nextErrs := channel()
	c.recordPeer(next, nextErrs, false)
	c.closeRefused(sc, ua.StatusBadCertificateRevoked)
	require.Empty(t, nextErrs)
	require.ErrorIs(t, <-errs, ua.StatusBadCertificateUntrusted)
}
