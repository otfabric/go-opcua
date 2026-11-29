// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"crypto/rsa"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// TestSessionBoundToSecureChannel checks that a session is served only on
// the SecureChannel it is associated with and that ActivateSession moves it
// to a new channel (Part 4 §5.7.3).
func TestSessionBoundToSecureChannel(t *testing.T) {
	srv := newTestServer()
	srv.cfg.usernameValidator = func(user, pass string) error {
		if pass == "secret" {
			return nil
		}
		return ua.StatusBadUserAccessDenied
	}
	offerTokens(srv, ua.SecurityPolicyURINone, ua.MessageSecurityModeNone, ua.UserTokenTypeUserName)
	svc := &SessionService{srv: srv}
	ctx := context.Background()

	scA := scNone()
	create, err := svc.CreateSession(ctx, scA, &ua.CreateSessionRequest{
		RequestHeader:           reqHeader(),
		EndpointURL:             "opc.tcp://localhost:4840",
		RequestedSessionTimeout: 5000,
		ClientNonce:             []byte("n"),
	}, 1)
	require.NoError(t, err)
	token := create.(*ua.CreateSessionResponse).AuthenticationToken

	activate := func(sc *uasc.SecureChannel, user string) error {
		_, err := svc.ActivateSession(ctx, sc, &ua.ActivateSessionRequest{
			RequestHeader:   &ua.RequestHeader{AuthenticationToken: token},
			ClientSignature: &ua.SignatureData{},
			UserIdentityToken: ua.NewExtensionObject(&ua.UserNameIdentityToken{
				UserName: user,
				Password: []byte("secret"),
			}),
		}, 2)
		return err
	}
	read := func(sc *uasc.SecureChannel) ua.StatusCode {
		_, st := srv.checkSession(sc, &ua.ReadRequest{RequestHeader: &ua.RequestHeader{AuthenticationToken: token}})
		return st
	}

	// The first ActivateSession has to come over the channel of CreateSession.
	require.ErrorIs(t, activate(scNone(), "alice"), ua.StatusBadSecureChannelIDInvalid)
	require.NoError(t, activate(scA, "alice"))

	// Another channel cannot use the session.
	scB := scNone()
	require.Equal(t, ua.StatusOK, read(scA))
	require.Equal(t, ua.StatusBadSecureChannelIDInvalid, read(scB))
	_, err = svc.CloseSession(ctx, scB, &ua.CloseSessionRequest{RequestHeader: &ua.RequestHeader{AuthenticationToken: token}}, 3)
	require.ErrorIs(t, err, ua.StatusBadSecureChannelIDInvalid)

	// A channel with other security cannot take the session over.
	scSigned := uasc.NewCryptoChannel(&uasc.Config{
		SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256,
		SecurityMode:      ua.MessageSecurityModeSign,
	})
	require.ErrorIs(t, activate(scSigned, "alice"), ua.StatusBadSecureChannelIDInvalid)

	// Nor can another user.
	require.ErrorIs(t, activate(scB, "mallory"), ua.StatusBadIdentityChangeNotSupported)
	require.Equal(t, ua.StatusOK, read(scA))

	// The same user moves the session to the new channel; the old one is
	// rejected from then on.
	require.NoError(t, activate(scB, "alice"))
	require.Equal(t, ua.StatusOK, read(scB))
	require.Equal(t, ua.StatusBadSecureChannelIDInvalid, read(scA))

	// The user may change on the channel of the session.
	require.NoError(t, activate(scB, "bob"))

	_, err = svc.CloseSession(ctx, scB, &ua.CloseSessionRequest{RequestHeader: &ua.RequestHeader{AuthenticationToken: token}}, 4)
	require.NoError(t, err)
}

func TestSameChannelSecurityAndIdentity(t *testing.T) {
	mk := func(policy string, mode ua.MessageSecurityMode, cert []byte) *uasc.SecureChannel {
		return uasc.NewCryptoChannel(&uasc.Config{SecurityPolicyURI: policy, SecurityMode: mode, RemoteCertificate: cert})
	}
	a := mk(ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSign, []byte("cert"))
	require.True(t, sameChannelSecurity(a, mk(ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSign, []byte("cert"))))
	require.False(t, sameChannelSecurity(a, mk(ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSignAndEncrypt, []byte("cert"))))
	require.False(t, sameChannelSecurity(a, mk(ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSign, []byte("other"))))
	require.False(t, sameChannelSecurity(a, nil))
	require.True(t, sameChannelSecurity(nil, nil))

	// The issuers that may follow the certificate are not part of it.
	p := pushPKI(t)
	chain := slices.Concat(p.IssuedCert, p.CACert)
	require.True(t, sameCertificate(chain, p.IssuedCert))
	require.True(t, sameCertificate(p.IssuedCert, chain))
	require.True(t, sameCertificate(nil, nil))
	require.False(t, sameCertificate(p.IssuedCert, p.ClientCert))
	require.False(t, sameCertificate(p.IssuedCert, nil))
	require.False(t, sameCertificate(nil, p.IssuedCert))

	none := issuedUser{}
	cert := &ua.X509IdentityToken{CertificateData: []byte("c")}
	require.True(t, sameIdentity(cert, &ua.X509IdentityToken{CertificateData: []byte("c")}, none, none))
	require.False(t, sameIdentity(cert, &ua.X509IdentityToken{CertificateData: []byte("d")}, none, none))
	require.False(t, sameIdentity(cert, &ua.AnonymousIdentityToken{}, none, none))
	require.True(t, sameIdentity(&ua.AnonymousIdentityToken{}, &ua.AnonymousIdentityToken{}, none, none))
	issued := &ua.IssuedIdentityToken{}
	require.False(t, sameIdentity(issued, issued, none, none), "nobody knows whose tokens they are")
	require.True(t, sameIdentity(issued, issued, issuedUser{key: "a"}, issuedUser{key: "a"}))
	require.False(t, sameIdentity(issued, issued, issuedUser{key: "a"}, issuedUser{key: "b"}))
}

func TestCertificateTokenPolicy(t *testing.T) {
	srv := newTestServer()
	srv.cfg.enabledSec = []security{{secPolicy: ua.SecurityPolicyURINone, secMode: ua.MessageSecurityModeNone}}
	require.Empty(t, srv.certificateTokenPolicy())
	srv.cfg.enabledSec = append(srv.cfg.enabledSec,
		security{secPolicy: ua.SecurityPolicyURIECCNistP256, secMode: ua.MessageSecurityModeSign},
		security{secPolicy: ua.SecurityPolicyURIECCNistP384, secMode: ua.MessageSecurityModeSign},
		security{secPolicy: "http://example/unsupported", secMode: ua.MessageSecurityModeSign})
	require.Equal(t, ua.SecurityPolicyURIECCNistP384, srv.certificateTokenPolicy())
	srv.cfg.enabledSec = append(srv.cfg.enabledSec,
		security{secPolicy: ua.SecurityPolicyURIBasic128Rsa15, secMode: ua.MessageSecurityModeSign},
		security{secPolicy: ua.SecurityPolicyURIBasic256Sha256, secMode: ua.MessageSecurityModeSign})
	require.Equal(t, ua.SecurityPolicyURIBasic256Sha256, srv.certificateTokenPolicy())
}

// TestAnonymousSessionMove: "If an Anonymous UserIdentityToken is used, then
// ActivateSession over a new SecureChannel shall fail if the SecureChannel is
// using Sign" (OPC 10000-4 §5.7.3.1). A refused one leaves the session on its
// channel.
func TestAnonymousSessionMove(t *testing.T) {
	for _, tc := range []struct {
		mode ua.MessageSecurityMode
		want ua.StatusCode
	}{
		{ua.MessageSecurityModeNone, ua.StatusOK},
		{ua.MessageSecurityModeSign, ua.StatusBadIdentityTokenRejected},
		{ua.MessageSecurityModeSignAndEncrypt, ua.StatusOK},
	} {
		t.Run(tc.mode.String(), func(t *testing.T) {
			pki, err := testpki.Get()
			require.NoError(t, err)
			srv := newTestServer()
			policy := ua.SecurityPolicyURIBasic256Sha256
			if tc.mode == ua.MessageSecurityModeNone {
				policy = ua.SecurityPolicyURINone
			}
			offerTokens(srv, policy, tc.mode, ua.UserTokenTypeAnonymous)
			channel := func(local, remote []byte, key *rsa.PrivateKey) *uasc.SecureChannel {
				return uasc.NewCryptoChannel(&uasc.Config{SecurityPolicyURI: policy, SecurityMode: tc.mode,
					Certificate: local, LocalKey: key, RemoteCertificate: remote})
			}
			client := channel(pki.ClientCert, pki.ServerCert, pki.ClientKey)
			chA := channel(pki.ServerCert, pki.ClientCert, pki.ServerKey)
			chB := channel(pki.ServerCert, pki.ClientCert, pki.ServerKey)

			svc := &SessionService{srv: srv}
			sess := srv.sb.NewSession()
			sess.remoteCertificate = pki.ClientCert
			sess.serverNonce = []byte("0123456789abcdef0123456789abcdef")
			sess.channel.Store(chA)
			activate := func(sc *uasc.SecureChannel, token *ua.ExtensionObject) error {
				sig, _, err := client.NewActivateSessionSignature(pki.ServerCert, sess.serverNonce, nil)
				require.NoError(t, err)
				_, err = svc.ActivateSession(context.Background(), sc, &ua.ActivateSessionRequest{
					RequestHeader:     &ua.RequestHeader{AuthenticationToken: sess.AuthTokenID},
					ClientSignature:   &ua.SignatureData{Signature: sig},
					UserIdentityToken: token,
				}, 1)
				return err
			}
			anonymous := ua.NewExtensionObject(&ua.AnonymousIdentityToken{})
			require.NoError(t, activate(chA, anonymous))
			require.NoError(t, activate(chA, nil), "the same channel")
			// A null token is an anonymous one.
			for _, token := range []*ua.ExtensionObject{nil, anonymous} {
				err := activate(chB, token)
				if tc.want == ua.StatusOK {
					require.NoError(t, err)
					require.True(t, sess.boundTo(chB))
					continue
				}
				require.ErrorIs(t, err, tc.want)
				require.True(t, sess.boundTo(chA))
			}
		})
	}
}
