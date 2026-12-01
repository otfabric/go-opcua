// SPDX-License-Identifier: MIT

package server

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

// TestVirtualChannelIdentity: a session of opc.https or opcua+uajson has the
// application instance certificate and the key that are in use when it is
// created, and keeps them.
func TestVirtualChannelIdentity(t *testing.T) {
	f := newChainSessionFixture(t, false)
	srv := f.svc.srv
	srv.hs = &httpsServer{vc: &virtualChannels{channels: map[string]*virtualChannel{chainPolicy: {sc: f.sc}}}}
	web := *srv.endpoints[len(srv.endpoints)-1]
	web.TransportProfileURI = ua.TransportProfileHTTPS
	srv.endpoints = append(srv.endpoints, &web)

	check := func(cs *ua.CreateSessionResponse, cert []byte) {
		t.Helper()
		require.Equal(t, cert, cs.ServerCertificate)
		require.NoError(t, f.client.VerifyCreateSessionSignature(cert, chainClientNonce, cs.ServerNonce, cs.ServerSignature.Signature))
	}
	activate := func(cs *ua.CreateSessionResponse) error {
		clientSig, _, err := f.client.NewActivateSessionSignature(cs.ServerCertificate, cs.ServerNonce, chainClientNonce)
		require.NoError(t, err)
		userSig, _, err := f.client.NewSessionUserTokenSignature("", cs.ServerCertificate, cs.ServerNonce, chainClientNonce)
		require.NoError(t, err)
		return f.activate(cs.AuthenticationToken, clientSig, userSig, &ua.X509IdentityToken{CertificateData: f.pki.IssuedCert})
	}
	before := f.create()
	check(before, f.pki.ServerCert)

	srv.cfg.replaceIdentity(f.pki.ServerCert, f.pki.IssuedCert, f.pki.IssuedKey)
	after := f.create()
	check(after, f.pki.IssuedCert)
	require.NoError(t, activate(before))
	require.NoError(t, activate(after))

	for _, c := range []struct {
		cs   *ua.CreateSessionResponse
		cert []byte
	}{{before, f.pki.ServerCert}, {after, f.pki.IssuedCert}} {
		sess := srv.sb.Session(c.cs.AuthenticationToken)
		pass, alg, err := f.client.EncryptUserPassword("", "secret", c.cert, sess.serverNonce)
		require.NoError(t, err)
		got, sc := f.svc.decryptUserPassword(f.sc, sess, &ua.UserNameIdentityToken{Password: pass, EncryptionAlgorithm: alg}, sess.serverNonce)
		require.Equal(t, ua.StatusOK, sc)
		require.Equal(t, "secret", string(got))
	}
}
