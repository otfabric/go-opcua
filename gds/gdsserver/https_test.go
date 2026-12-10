// SPDX-License-Identifier: MIT

package gdsserver

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/gds"
	"github.com/otfabric/go-opcua/gds/gdsid"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// TestHTTPS: the Methods of the GDS that need an encrypted channel (Part 12
// §7.9.3 to §7.9.5) work over opc.https with a policy that SignAndEncrypt is
// enabled for, and are refused there with one that has Sign alone and with None.
// Those that need an authenticated one take the mode Sign. A session there has no
// certificate of its channel, which ApplicationSelfAdmin needs, and which
// FinishRequest is bound to: certificate requests are made over a SecureChannel.
func TestHTTPS(t *testing.T) {
	t.Parallel()
	const full, signAlone = ua.SecurityPolicyURIECCNistP256, ua.SecurityPolicyURIBasic256Sha256
	p := pkiOf(t)
	e := newEnv(t, Config{SelfAdmin: selfAdminAll, AutoApprove: true},
		server.HTTPSEndPoint("localhost", 0), server.TLSConfig(testutil.TLS(t).ServerConfig()),
		server.ApplicationIdentity(p.ServerCert, p.ServerKey), server.EnableSecurity(signAlone, ua.MessageSecurityModeSign))
	ctx := ctxT(t)
	var url string
	for _, u := range e.srv.URLs() {
		if ua.TransportProfileForURL(u) == ua.TransportProfileHTTPS {
			url = u
		}
	}
	tlsc := opcua.TLSConfig(testutil.TLS(t).ClientConfig())
	eps, err := opcua.GetEndpoints(ctx, url, tlsc)
	require.NoError(t, err)
	dial := func(policy, user string) *opcua.Client {
		t.Helper()
		mode := ua.MessageSecurityModeSign
		opts := []opcua.Option{tlsc, opcua.InsecureNoSecurity(), opcua.AutoReconnect(false)}
		switch policy {
		case full:
			id := p.ECC.Client[testpki.CurveP256]
			opts = append(opts, opcua.Certificate(id.Cert), opcua.PrivateKeySigner(id.Key), opcua.TrustedCertificates(p.ECC.Server[testpki.CurveP256].X509))
		case signAlone:
			opts = append(opts, opcua.Certificate(p.ClientCert), opcua.PrivateKey(p.ClientKey), opcua.TrustedCertificates(p.ServerCertX509))
		default:
			mode = ua.MessageSecurityModeNone
		}
		var ep *ua.EndpointDescription
		for _, x := range eps {
			if x.TransportProfileURI == ua.TransportProfileHTTPS && x.SecurityPolicyURI == policy && x.SecurityMode == mode {
				ep = x
			}
		}
		require.NotNil(t, ep, policy)
		auth, userOpt := ua.UserTokenTypeAnonymous, opcua.AuthAnonymous()
		if user != "" {
			auth, userOpt = ua.UserTokenTypeUserName, opcua.AuthUsername(user, password)
		}
		c, err := opcua.NewClient(url, append(opts, opcua.SecurityFromEndpoint(ep, auth), userOpt)...)
		require.NoError(t, err)
		require.NoError(t, c.Connect(ctx))
		cleanup.Register(t, func() { _ = c.Close(ctx) })
		return c
	}

	appID, err := gds.NewPullClient(dial(full, userDiscoveryAdmin)).RegisterApplication(ctx, record("urn:test:https"))
	require.NoError(t, err)
	_, err = gds.NewPullClient(dial(signAlone, userDiscoveryAdmin)).RegisterApplication(ctx, record("urn:test:https2"))
	require.NoError(t, err)
	_, err = gds.NewPullClient(dial(ua.SecurityPolicyURINone, userDiscoveryAdmin)).RegisterApplication(ctx, record("urn:test:https3"))
	require.ErrorIs(t, err, ua.StatusBadSecurityModeInsufficient)

	// A session there has no client certificate of its channel, which
	// FinishRequest is bound to (Part 12 §7.9.5): it makes no request, and
	// finishes none that a SecureChannel made.
	csr := csrFor(t, newKey(t, testpki.CurveP256), "urn:test:https")
	ca := gds.NewPullClient(dial(full, userCAAdmin))
	_, err = ca.StartSigningRequest(ctx, appID, nil, nil, csr)
	require.ErrorIs(t, err, ua.StatusBadUserAccessDenied)
	_, err = ca.StartNewKeyPairRequest(ctx, appID, nil)
	require.ErrorIs(t, err, ua.StatusBadUserAccessDenied)
	req, err := e.caAdmin().StartSigningRequest(ctx, appID, nil, nil, csr)
	require.NoError(t, err)
	e.approve(req)
	_, err = ca.FinishRequest(ctx, appID, req)
	require.ErrorIs(t, err, ua.StatusBadUserAccessDenied)
	_, err = e.caAdmin().FinishRequest(ctx, appID, req)
	require.NoError(t, err)
	_, err = gds.NewPullClient(dial(full, "")).StartSigningRequest(ctx, appID, nil, nil, csr)
	require.ErrorIs(t, err, ua.StatusBadUserAccessDenied, "ApplicationSelfAdmin")

	trustList := func(policy string) *gds.Client {
		c := gds.New(dial(policy, userCAAdmin))
		c.TrustList = e.gds.node(gdsid.DirectoryCertificateGroupsDefaultApplicationGroupTrustList)
		return c
	}
	trustCA(t, trustList(full), p.ECC.CAs[testpki.CurveP384].Cert)
	for _, policy := range []string{signAlone, ua.SecurityPolicyURINone} {
		c := gds.NewPullClient(dial(policy, userCAAdmin))
		_, err = c.StartSigningRequest(ctx, appID, nil, nil, csr)
		require.ErrorIs(t, err, ua.StatusBadSecurityModeInsufficient, policy)
		_, err = c.StartNewKeyPairRequest(ctx, appID, nil)
		require.ErrorIs(t, err, ua.StatusBadSecurityModeInsufficient, policy)
		_, err = c.FinishRequest(ctx, appID, req)
		require.ErrorIs(t, err, ua.StatusBadSecurityModeInsufficient, policy)
		require.ErrorIs(t, trustList(policy).AddCertificate(ctx, p.ECC.CAs[testpki.CurveP256].Cert, false), ua.StatusBadSecurityModeInsufficient, policy)
	}
}
