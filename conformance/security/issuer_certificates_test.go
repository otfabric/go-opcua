// SPDX-License-Identifier: MIT

package security

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
	"github.com/otfabric/go-opcua/uasc"
)

// chainPKI are application certificates of an intermediate CA, of which each
// side trusts the root only.
type chainPKI struct {
	root, inter, server, client *testpki.Identity
	trust                       *ua.TrustListDataType
}

func newChainPKI(t *testing.T, newKey func() crypto.Signer) *chainPKI {
	t.Helper()
	issue := func(cn, uri string, ca bool, issuer *testpki.Identity) *testpki.Identity {
		c, err := testpki.Issue(newKey(), cn, uri, ca, issuer)
		require.NoError(t, err)
		return c
	}
	crl := func(ca *testpki.Identity) []byte {
		der, err := testpki.NewCRL(ca.X509, ca.Key, nil)
		require.NoError(t, err)
		return der
	}
	p := &chainPKI{root: issue("chain root", "", true, nil)}
	p.inter = issue("chain intermediate", "", true, p.root)
	p.server = issue("chain server", testpki.ServerAppURI, false, p.inter)
	p.client = issue("chain client", testpki.ClientAppURI, false, p.inter)
	p.trust = &ua.TrustListDataType{TrustedCertificates: [][]byte{p.root.Cert}, TrustedCrls: [][]byte{crl(p.root)}, IssuerCrls: [][]byte{crl(p.inter)}}
	return p
}

func rsaKey(t *testing.T) func() crypto.Signer {
	return func() crypto.Signer {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		return k
	}
}

func curveKey(t *testing.T, curve string) func() crypto.Signer {
	return func() crypto.Signer {
		k, err := testpki.NewKey(curve)
		require.NoError(t, err)
		return k
	}
}

// recordOPN has proxy collect the security headers of the OpenSecureChannel
// messages of a direction.
func recordOPN(proxy *testutil.ChaosProxy, d testutil.Direction) func() []*uasc.AsymmetricSecurityHeader {
	var mu sync.Mutex
	var out []*uasc.AsymmetricSecurityHeader
	proxy.SetFrameMangle(d, func(msg []byte) [][]byte {
		if string(msg[:3]) == "OPN" {
			h := new(uasc.AsymmetricSecurityHeader)
			if _, err := h.Decode(msg[12:]); err == nil {
				mu.Lock()
				out = append(out, h)
				mu.Unlock()
			}
		}
		return [][]byte{msg}
	})
	return func() []*uasc.AsymmetricSecurityHeader {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(out)
	}
}

// TestIssuerCertificates: GetEndpoints, OpenSecureChannel and CreateSession
// carry the issuers of the certificates (OPC 10000-6 §6.2.6), so that each side
// can validate a certificate whose CA it does not have (OPC 10000-4 §6.1.3).
// Thumbprints and signatures are those of the certificate.
func TestIssuerCertificates(t *testing.T) {
	t.Parallel()
	rsaPKI := newChainPKI(t, rsaKey(t))
	tlsOpt := opcua.TLSConfig(testutil.TLS(t).ClientConfig())
	for _, tt := range []struct {
		name    string
		policy  string
		mode    ua.MessageSecurityMode
		profile string
		pki     *chainPKI
	}{
		{"opc.tcp/Basic256Sha256/Sign", ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSign, ua.TransportProfileUATCP, rsaPKI},
		{"opc.tcp/Aes256Sha256RsaPss", ua.SecurityPolicyURIAes256Sha256RsaPss, ua.MessageSecurityModeSignAndEncrypt, ua.TransportProfileUATCP, rsaPKI},
		{"opc.tcp/ECC_nistP256", ua.SecurityPolicyURIECCNistP256, ua.MessageSecurityModeSignAndEncrypt, ua.TransportProfileUATCP, newChainPKI(t, curveKey(t, testpki.CurveP256))},
		// With SecureChannelEnhancements, "the channel bound Signature method
		// always uses the leaf Certificate" (OPC 10000-4 §6.1.8).
		{"opc.tcp/ECC_nistP256_AesGcm", ua.SecurityPolicyURIECCNistP256AesGcm, ua.MessageSecurityModeSignAndEncrypt, ua.TransportProfileUATCP, newChainPKI(t, curveKey(t, testpki.CurveP256))},
		{"opc.wss/Basic256Sha256", ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSignAndEncrypt, ua.TransportProfileWSS, rsaPKI},
		{"opc.https/Basic256Sha256", ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSign, ua.TransportProfileHTTPS, rsaPKI},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			p := tt.pki
			start := func(opts ...server.Option) *server.Server {
				srv, _ := testutil.NewTransportTestServer(t, slices.Concat([]server.Option{
					server.ApplicationIdentity(p.server.Cert, p.server.Key), server.WithClientTrustList(p.trust),
					server.EnableSecurity(tt.policy, ua.MessageSecurityModeSign), server.EnableSecurity(tt.policy, ua.MessageSecurityModeSignAndEncrypt),
					server.EnableAuthMode(ua.UserTokenTypeUserName),
					server.WithUsernameValidator(func(user, password string) error {
						if user != "alice" || password != "wonderland" {
							return ua.StatusBadUserAccessDenied
						}
						return nil
					}),
				}, opts)...)
				return srv
			}
			connect := func(srv *server.Server, chain bool) (c *opcua.Client, ep *ua.EndpointDescription, sent [2]func() []*uasc.AsymmetricSecurityHeader, err error) {
				for _, e := range srv.Endpoints() {
					if e.TransportProfileURI == tt.profile && e.SecurityPolicyURI == tt.policy && e.SecurityMode == tt.mode {
						ep = e
					}
				}
				require.NotNil(t, ep)
				_, hostport, _ := strings.Cut(ep.EndpointURL, "://")
				hostport, _, _ = strings.Cut(hostport, "/")
				proxy := testutil.NewChaosProxy(t, hostport, 1)
				for _, d := range []testutil.Direction{testutil.ClientToServer, testutil.ServerToClient} {
					sent[d] = recordOPN(proxy, d)
				}
				url := ep.EndpointURL
				if tt.profile == ua.TransportProfileUATCP {
					url = proxy.EndpointURL()
				}
				opts := []opcua.Option{tlsOpt, opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeUserName), opcua.AuthUsername("alice", "wonderland"),
					opcua.Certificate(p.client.Cert), opcua.PrivateKeySigner(p.client.Key), opcua.TrustList(p.trust), opcua.AutoReconnect(false)}
				if chain {
					opts = append(opts, opcua.IssuerCertificates(p.root.Cert, p.inter.Cert))
				}
				c, err = opcua.NewClient(url, opts...)
				require.NoError(t, err)
				return c, ep, sent, c.Connect(ctx)
			}
			chainOf := func(c *testpki.Identity) []byte { return slices.Concat(c.Cert, p.inter.Cert, p.root.Cert) }

			// Without the issuers neither side can validate the other.
			leafOnly := start()
			_, ep, _, err := connect(leafOnly, true)
			require.ErrorIs(t, err, ua.StatusBadCertificateChainIncomplete)
			require.Equal(t, p.server.Cert, ep.ServerCertificate)
			srv := start(server.IssuerCertificates(p.inter.Cert), server.IssuerCertificates(p.root.Cert))
			_, _, _, err = connect(srv, false)
			require.ErrorIs(t, err, ua.StatusBadSecurityChecksFailed)

			c, ep, sent, err := connect(srv, true)
			require.NoError(t, err)
			require.Equal(t, chainOf(p.server), ep.ServerCertificate, "GetEndpoints")
			v, err := c.Node(ua.NewNumericNodeID(0, 2258)).Value(ctx)
			require.NoError(t, err)
			require.NotNil(t, v.Value())
			require.NoError(t, c.Close(ctx))

			if tt.profile != ua.TransportProfileUATCP {
				return
			}
			fromClient, fromServer := sent[testutil.ClientToServer](), sent[testutil.ServerToClient]()
			require.Len(t, fromClient, 1)
			require.Len(t, fromServer, 1)
			require.Equal(t, chainOf(p.client), fromClient[0].SenderCertificate)
			require.Equal(t, uapolicy.Thumbprint(p.server.Cert), fromClient[0].ReceiverCertificateThumbprint)
			require.Equal(t, chainOf(p.server), fromServer[0].SenderCertificate)
			require.Equal(t, uapolicy.Thumbprint(p.client.Cert), fromServer[0].ReceiverCertificateThumbprint)
		})
	}
}

// TestIssuerCertificates_Endpoints: the certificates of an endpoint are the same
// one with and without the issuers, as in SameCertificate of OpenSecureChannel
// and CreateSession.
func TestIssuerCertificates_Endpoints(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	p := newChainPKI(t, curveKey(t, testpki.CurveP256))
	// The client sends no issuers here: the server has the intermediate.
	trust := *p.trust
	trust.IssuerCertificates = [][]byte{p.inter.Cert}
	_, urls := testutil.NewTransportTestServer(t, server.ApplicationIdentity(p.server.Cert, p.server.Key), server.WithClientTrustList(&trust),
		server.IssuerCertificates(p.inter.Cert, p.root.Cert), server.EnableSecurity(ua.SecurityPolicyURIECCNistP256, ua.MessageSecurityModeSign))
	connect := func(change func(*ua.EndpointDescription)) error {
		var eps []*ua.EndpointDescription
		var pick *ua.EndpointDescription
		discovered, err := opcua.GetEndpoints(ctx, urls.TCP)
		require.NoError(t, err)
		for _, ep := range discovered {
			change(ep)
			eps = append(eps, ep)
			if ep.SecurityMode == ua.MessageSecurityModeSign && ep.TransportProfileURI == ua.TransportProfileUATCP {
				pick = ep
			}
		}
		c, err := opcua.NewClient(urls.TCP, opcua.SecurityFromEndpoint(pick, ua.UserTokenTypeAnonymous), opcua.DiscoveredEndpoints(eps),
			opcua.Certificate(p.client.Cert), opcua.PrivateKeySigner(p.client.Key), opcua.TrustList(p.trust), opcua.AutoReconnect(false))
		require.NoError(t, err)
		if err := c.Connect(ctx); err != nil {
			return err
		}
		return c.Close(ctx)
	}
	require.NoError(t, connect(func(*ua.EndpointDescription) {}))
	require.NoError(t, connect(func(ep *ua.EndpointDescription) {
		ep.ServerCertificate = slices.Concat(p.server.Cert, p.inter.Cert)
	}))
	// The client compares no certificates of the endpoint list ("Only the
	// recommended parameters shall be verified by the Client", Part 4
	// §5.7.2.2): another certificate in the endpoints it did not choose
	// does not matter, another one in the endpoint it connects to does.
	require.NoError(t, connect(func(ep *ua.EndpointDescription) {
		if ep.SecurityMode != ua.MessageSecurityModeSign {
			ep.ServerCertificate = p.inter.Cert
		}
	}))
	require.Error(t, connect(func(ep *ua.EndpointDescription) {
		if ep.SecurityMode == ua.MessageSecurityModeSign {
			ep.ServerCertificate = p.inter.Cert
		}
	}))
}
