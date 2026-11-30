// SPDX-License-Identifier: MIT

package uasc

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uacp"
	"github.com/otfabric/go-opcua/uapolicy"
)

// The SenderCertificate of OpenSecureChannel messages with the issuers of the
// certificate (OPC 10000-6 §6.7.2.3).

func smallACK() *uacp.Acknowledge {
	return &uacp.Acknowledge{ReceiveBufSize: 8192, SendBufSize: 8192}
}

// opnChunk returns an OpenSecureChannel request for conn as it is sent, and its
// security header.
func opnChunk(t *testing.T, conn *uacp.Conn, uri string, cert []byte, key crypto.Signer, remote crypto.PublicKey) (header *AsymmetricSecurityHeader, chunk []byte) {
	t.Helper()
	algo, err := uapolicy.AsymmetricKeys(uri, key, remote)
	require.NoError(t, err)
	kx, err := uapolicy.NewKeyExchange(uri, uapolicy.RoleClient)
	require.NoError(t, err)
	inst := &channelInstance{sc: &SecureChannel{c: conn, kind: client, serverThumbprint: make([]byte, 20),
		cfg: &Config{SecurityPolicyURI: uri, SecurityMode: ua.MessageSecurityModeSignAndEncrypt, Certificate: cert, Logger: testLogger}}, algo: algo}
	m := inst.newMessage(&ua.OpenSecureChannelRequest{RequestHeader: covReqHeader(1), SecurityMode: ua.MessageSecurityModeSignAndEncrypt,
		ClientNonce: kx.Nonce()}, id.OpenSecureChannelRequestEncodingDefaultBinary, 1)
	b, err := m.Encode()
	require.NoError(t, err)
	chunk, err = inst.signAndEncrypt(m, b)
	require.NoError(t, err)
	header = new(AsymmetricSecurityHeader)
	_, err = header.Decode(chunk[12:])
	require.NoError(t, err)
	return header, chunk
}

// TestSenderCertificate: "the process stops after the last whole Certificate
// that can be added without exceeding the MaxSenderCertificateSize limit".
func TestSenderCertificate(t *testing.T) {
	p, err := testpki.Get()
	require.NoError(t, err)
	ln, conn, sconn := covConnect(t, nil, smallACK())
	cleanup.Register(t, func() { _ = conn.Close(); _ = sconn.Close(); _ = ln.Close() })
	require.Equal(t, uint32(8192), conn.SendBufSize())
	key4096, err := rsa.GenerateKey(rand.Reader, 4096)
	require.NoError(t, err)
	big, err := testpki.Issue(key4096, "big", "", false, nil)
	require.NoError(t, err)
	ecc := p.ECC.Client[testpki.CurveP256]

	for _, tt := range []struct {
		name   string
		uri    string
		cert   []byte
		key    crypto.Signer
		remote crypto.PublicKey
	}{
		{"Basic256Sha256", ua.SecurityPolicyURIBasic256Sha256, p.ClientCert, p.ClientKey, &p.ServerKey.PublicKey},
		{"Aes256Sha256RsaPss", ua.SecurityPolicyURIAes256Sha256RsaPss, p.ClientCert, p.ClientKey, &p.ServerKey.PublicKey},
		{"RSA 4096", ua.SecurityPolicyURIBasic256Sha256, big.Cert, key4096, &key4096.PublicKey},
		{"RSA 4096 to 2048", ua.SecurityPolicyURIBasic256Sha256, big.Cert, key4096, &p.ServerKey.PublicKey},
		{"ECC", ua.SecurityPolicyURIECCNistP256, ecc.Cert, ecc.Key, p.ECC.Server[testpki.CurveP256].X509.PublicKey},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, alone := opnChunk(t, conn, tt.uri, tt.cert, tt.key, tt.remote)
			// Issuers of ever other sizes, so that the limit is met at every
			// distance from a whole certificate.
			for pad := range 24 {
				ca, err := testpki.Issue(p.CAKey, "issuer"+strings.Repeat("x", pad*7), "", true, nil)
				require.NoError(t, err)
				cert := slices.Concat(tt.cert, ca.Cert)
				h, chunk := opnChunk(t, conn, tt.uri, cert, tt.key, tt.remote)
				require.Equal(t, cert, h.SenderCertificate, "it fits")
				require.Equal(t, len(alone)+len(ca.Cert), len(chunk))
				for range 20 {
					cert = append(cert, ca.Cert...)
				}
				h, chunk = opnChunk(t, conn, tt.uri, cert, tt.key, tt.remote)
				require.LessOrEqual(t, len(chunk), 8192)
				require.Greater(t, len(chunk)+len(ca.Cert), 8192, "one more does not fit")
				n := (len(h.SenderCertificate) - len(tt.cert)) / len(ca.Cert)
				require.Equal(t, cert[:len(tt.cert)+n*len(ca.Cert)], h.SenderCertificate, "whole certificates")
			}
		})
	}

	// A certificate that is no DER is sent as it is.
	h, _ := opnChunk(t, conn, ua.SecurityPolicyURIBasic256Sha256, []byte{1, 2}, p.ClientKey, &p.ServerKey.PublicKey)
	require.Equal(t, []byte{1, 2}, h.SenderCertificate)
}

// TestSenderCertificate_None: "This field shall be null if the Message is not
// signed".
func TestSenderCertificate_None(t *testing.T) {
	pki, err := testpki.Get()
	require.NoError(t, err)
	cert := slices.Concat(pki.IssuedCert, pki.CACert)
	p := newCovPair(t, covNone, covOpts{
		tweakClient: func(c *Config) { c.Certificate = cert },
		tweakServer: func(c *Config) { c.Certificate = cert },
	})
	p.read(t, 1)
	require.Nil(t, p.server.RemoteCertificate())
	m := (&channelInstance{sc: p.client}).newMessage(&ua.OpenSecureChannelRequest{}, id.OpenSecureChannelRequestEncodingDefaultBinary, 1)
	require.Nil(t, m.SenderCertificate)
}

// TestChannelWithIssuers opens and renews channels whose ends send more issuers
// than fit.
func TestChannelWithIssuers(t *testing.T) {
	pki, err := testpki.Get()
	require.NoError(t, err)
	var issuers []byte
	for range 10 {
		issuers = append(issuers, pki.CACert...)
	}
	for _, pol := range []covPolicy{covRSA, covRSASign, covECC, covAEAD, covCurve25519} {
		t.Run(pol.name, func(t *testing.T) {
			cid, sid := covIdentities(t, pol)
			p := newCovPair(t, pol, covOpts{
				clientACK:   smallACK(),
				serverACK:   smallACK(),
				tweakClient: func(c *Config) { c.Certificate = slices.Concat(cid.cert, issuers) },
				tweakServer: func(c *Config) {
					c.Certificate = slices.Concat(sid.cert, issuers)
					c.LocalPrivateKey = sid.key
					if c.LocalIdentity != nil {
						c.LocalIdentity = func(string) ([]byte, crypto.Signer, error) { return slices.Concat(sid.cert, issuers), sid.key, nil }
					}
				},
			})
			p.read(t, 3)
			got := p.server.RemoteCertificate()
			require.Greater(t, len(got), len(cid.cert))
			require.Less(t, len(got), len(cid.cert)+len(issuers))
			require.Equal(t, slices.Concat(cid.cert, issuers)[:len(got)], got)
			require.Equal(t, slices.Concat(sid.cert, issuers), p.server.LocalCertificate())

			// A renewal with the certificate alone is one of the same
			// certificate.
			p.client.cfg.Certificate = cid.cert
			require.NoError(t, p.client.Renew(context.Background()))
			p.read(t, 3)
			require.Equal(t, got, p.server.RemoteCertificate())
		})
	}
}

// TestSenderCertificate_TooLarge: "The Stack shall close the channel and report
// an error to the application if the SenderCertificate is too large for the
// buffer size supported by the transport layer".
func TestSenderCertificate_TooLarge(t *testing.T) {
	pki, err := testpki.Get()
	require.NoError(t, err)
	huge, err := testpki.Issue(pki.ClientKey, strings.Repeat("x", 9000), "", false, nil)
	require.NoError(t, err)
	p := newCovPair(t, covRSA, covOpts{clientACK: smallACK(), noOpen: true,
		tweakClient: func(c *Config) { c.Certificate = slices.Concat(huge.Cert, pki.CACert) }})
	require.ErrorIs(t, p.client.Open(context.Background()), errors.ErrMessageTooLarge)

	// The server does not answer, and reports the error.
	p = newCovPair(t, covRSA, covOpts{serverACK: smallACK(), noOpen: true, tweakServer: func(c *Config) {
		c.Certificate, c.LocalPrivateKey = huge.Cert, pki.ClientKey
	}, tweakClient: func(c *Config) {
		c.RemoteCertificate = huge.Cert
		c.RequestTimeout = time.Second
	}})
	require.Error(t, p.client.Open(context.Background()))
	p.waitSrvErr(t, errors.ErrMessageTooLarge)
}

// TestServerOPN_HostileChain: what follows the certificate has to be whole
// certificates; those that do not belong to it do not matter to the channel.
func TestServerOPN_HostileChain(t *testing.T) {
	pki, err := testpki.Get()
	require.NoError(t, err)
	for name, tt := range map[string]struct {
		tail []byte
		ok   bool
	}{
		"unrelated":  {slices.Concat(pki.StrangerCert, pki.StrangerCert, pki.ClientCert), true},
		"garbage":    {[]byte{1, 2, 3}, false},
		"truncated":  {pki.CACert[:len(pki.CACert)-1], false},
		"length":     {[]byte{0x30, 0x84, 0xff, 0xff, 0xff, 0xff}, false},
		"no certs":   {[]byte{0x30, 0x00}, false},
		"after root": {slices.Concat(pki.CACert, []byte{0}), false},
	} {
		t.Run(name, func(t *testing.T) {
			p := newCovPair(t, covRSA, covOpts{noOpen: true,
				tweakClient: func(c *Config) {
					c.Certificate = slices.Concat(pki.ClientCert, tt.tail)
					c.RequestTimeout = time.Second
				}})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tt.ok {
				require.NoError(t, p.client.Open(ctx))
				require.Equal(t, slices.Concat(pki.ClientCert, tt.tail), p.server.RemoteCertificate())
				return
			}
			go func() { _ = p.client.Open(ctx) }()
			msg := p.waitSrvErr(t, nil)
			require.Error(t, msg.Err)
			require.Nil(t, p.server.activeInstanceOrNil())
		})
	}
}
