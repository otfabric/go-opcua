// SPDX-License-Identifier: MIT

package uasc

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
	"github.com/stretchr/testify/require"
)

func requireDisconnected(t *testing.T, s *SecureChannel) {
	t.Helper()
	select {
	case <-s.disconnected:
	case <-time.After(covWait):
		t.Fatal("the channel is still open")
	}
}

// The client checks the server certificate before every renewal (Part 4
// §6.1.7): the channel goes on while it is accepted, and closes, without
// asking for a token, when it is refused.
func TestRenewal_ServerCertificateChecked(t *testing.T) {
	for _, pol := range []covPolicy{covRSA, covECC, covAEAD} {
		t.Run(pol.name, func(t *testing.T) {
			refused := errors.New("revoked")
			var refuse atomic.Bool
			var checks, opens atomic.Int32
			_, sid := covIdentities(t, pol)
			p := newCovPair(t, pol, covOpts{
				tweakClient: func(c *Config) {
					c.RenewalCertificateValidator = func(der []byte) error {
						checks.Add(1)
						if !slices.Equal(der, sid.cert) {
							return errors.New("another certificate")
						}
						if refuse.Load() {
							return refused
						}
						return nil
					}
				},
				tweakServer: func(c *Config) {
					c.OpenSecureChannelHook = func(*ua.OpenSecureChannelRequest, ua.StatusCode) { opens.Add(1) }
				},
			})
			require.Zero(t, checks.Load(), "the opening is checked by the owner of the channel")
			for range 3 {
				require.NoError(t, p.client.Renew(context.Background()))
				p.read(t, 1)
			}
			require.EqualValues(t, 3, checks.Load())

			refuse.Store(true)
			require.ErrorIs(t, p.client.Renew(context.Background()), refused)
			requireDisconnected(t, p.client)
			<-p.srvDone
			require.EqualValues(t, 3, opens.Load()-1, "no renewal was requested")
			require.ErrorIs(t, <-p.clientErrs, refused)
			require.Error(t, p.tryRead(context.Background(), 1))
		})
	}
}

// A renewal the channel scheduled itself reports the refusal once.
func TestRenewal_ServerCertificateRefusedScheduled(t *testing.T) {
	refused := errors.New("expired")
	p := newCovPair(t, covECC, covOpts{tweakClient: func(c *Config) {
		c.Lifetime = 400
		c.RenewalCertificateValidator = func([]byte) error { return refused }
	}})
	require.ErrorIs(t, <-p.clientErrs, refused)
	requireDisconnected(t, p.client)
	<-p.srvDone
	require.Empty(t, p.clientErrs)
}

// The refusal waits for an earlier error to be read, for as long as a
// request may take.
func TestRenewal_ServerCertificateRefusedReport(t *testing.T) {
	refused := errors.New("untrusted")
	open := func(t *testing.T, timeout time.Duration) (*covPair, int) {
		p := newCovPair(t, covECC, covOpts{tweakClient: func(c *Config) {
			c.RequestTimeout = timeout
			c.RenewalCertificateValidator = func([]byte) error { return refused }
		}})
		for range cap(p.clientErrs) {
			p.clientErrs <- errors.New("earlier")
		}
		return p, cap(p.clientErrs)
	}
	t.Run("Read", func(t *testing.T) {
		p, n := open(t, time.Minute)
		done := make(chan error, 1)
		go func() { done <- p.client.Renew(context.Background()) }()
		requireDisconnected(t, p.client)
		for range n {
			require.NotErrorIs(t, <-p.clientErrs, refused)
		}
		require.ErrorIs(t, <-p.clientErrs, refused)
		require.ErrorIs(t, <-done, refused)
	})
	t.Run("NotRead", func(t *testing.T) {
		p, n := open(t, 50*time.Millisecond)
		require.ErrorIs(t, p.client.Renew(context.Background()), refused)
		requireDisconnected(t, p.client)
		require.Len(t, p.clientErrs, n)
	})
	t.Run("Closed", func(t *testing.T) {
		var p *covPair
		p = newCovPair(t, covECC, covOpts{tweakClient: func(c *Config) {
			c.RenewalCertificateValidator = func([]byte) error {
				_ = p.client.Close()
				return refused
			}
		}})
		require.ErrorIs(t, p.client.Renew(context.Background()), refused)
		require.Empty(t, p.clientErrs)
	})
}

// A scheduled renewal that fails because the channel closes reports nothing.
func TestRenewal_ClosedMeanwhile(t *testing.T) {
	var p *covPair
	checked := make(chan struct{})
	ready := make(chan struct{})
	p = newCovPair(t, covECC, covOpts{tweakClient: func(c *Config) {
		c.Lifetime = 400
		c.RenewalCertificateValidator = func([]byte) error {
			<-ready
			_ = p.client.Close()
			close(checked)
			return nil
		}
	}})
	close(ready)
	<-checked
	requireDisconnected(t, p.client)
	require.Never(t, func() bool { return len(p.clientErrs) > 0 }, 100*time.Millisecond, 10*time.Millisecond)
}

// reissued returns another certificate for the key of id.
func reissued(t *testing.T, id covIdentity) covIdentity {
	t.Helper()
	tmpl := testpki.CertTemplate("reissued", testpki.ServerAppURI)
	der, err := uapolicy.CreateCertificate(rand.Reader, tmpl, tmpl, id.key.Public(), id.key)
	require.NoError(t, err)
	return covIdentity{der, id.key}
}

// "The Client shall close the SecureChannel if the Certificate used to sign
// the response is not the same as the Certificate used to encrypt the
// request" (Part 6 §6.7.4), even if they have the same key.
func TestClientOpen_ResponseSignedWithAnotherCertificate(t *testing.T) {
	for _, pol := range []covPolicy{covRSA, covECC} {
		t.Run(pol.name, func(t *testing.T) {
			_, sid := covIdentities(t, pol)
			other := reissued(t, sid)
			p := newCovPair(t, pol, covOpts{noOpen: true, tweakServer: func(c *Config) {
				c.Certificate = other.cert
				if c.LocalIdentity != nil {
					c.LocalIdentity = nil
					c.LocalPrivateKey = other.key
				}
			}})
			require.ErrorIs(t, p.client.Open(context.Background()), ua.StatusBadSecurityChecksFailed)
			requireDisconnected(t, p.client)
		})
	}
	// The certificate may come with its issuers, on either side.
	t.Run("Chain", func(t *testing.T) {
		pki, err := testpki.Get()
		require.NoError(t, err)
		_, sid := covIdentities(t, covRSA)
		p := newCovPair(t, covRSA, covOpts{tweakServer: func(c *Config) { c.Certificate = slices.Concat(sid.cert, pki.CACert) }})
		p.read(t, 1)
		p = newCovPair(t, covRSA, covOpts{tweakClient: func(c *Config) { c.RemoteCertificate = slices.Concat(sid.cert, pki.CACert) }})
		p.read(t, 1)
	})
}

// "OpenSecureChannel returns Bad_CertificateInvalid in the case of a new
// Server ApplicationInstanceCertificate" (Part 4 §6.7).
func TestServerOPN_NewServerCertificate(t *testing.T) {
	newCert, newKey, err := testpki.SelfSigned("new server", testpki.ServerAppURI)
	require.NoError(t, err)
	_, sid := covIdentities(t, covRSA)
	for _, tt := range []struct {
		name       string
		thumbprint []byte
		want       ua.StatusCode
	}{
		{"the earlier certificate", uapolicy.Thumbprint(sid.cert), ua.StatusBadCertificateInvalid},
		{"the new certificate", uapolicy.Thumbprint(newCert), ua.StatusBadSecurityChecksFailed},
		{"none", nil, ua.StatusBadSecurityChecksFailed},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := newCovPair(t, covRSA, covOpts{
				noOpen:      true,
				tweakClient: func(c *Config) { c.Thumbprint = tt.thumbprint },
				tweakServer: func(c *Config) { c.Certificate, c.LocalPrivateKey = newCert, newKey },
			})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			opened := make(chan error, 1)
			go func() { opened <- p.client.Open(ctx) }()
			msg := p.waitSrvErr(t, nil)
			require.ErrorIs(t, msg.Err, tt.want)
			if tt.want == ua.StatusBadCertificateInvalid {
				require.ErrorIs(t, <-opened, tt.want)
				return
			}
			cancel()
			require.Error(t, <-opened)
		})
	}
}

// A server that refuses the client certificate at a renewal says why and
// closes the connection, long before the token expires.
func TestRenewal_ClientCertificateRefused(t *testing.T) {
	for _, tt := range []struct {
		verdict error
		want    ua.StatusCode
	}{
		{ua.StatusBadCertificateRevoked, ua.StatusBadCertificateRevoked},
		{fmt.Errorf("removed from the trust list"), ua.StatusBadCertificateUntrusted},
	} {
		var refuse atomic.Bool
		hooked := make(chan ua.StatusCode, 8)
		p := newCovPair(t, covECC, covOpts{tweakServer: func(c *Config) {
			c.OpenSecureChannelHook = func(_ *ua.OpenSecureChannelRequest, sc ua.StatusCode) { hooked <- sc }
			c.ClientCertificateValidator = func([]byte) error {
				if refuse.Load() {
					return tt.verdict
				}
				return nil
			}
		}})
		for range 3 {
			require.NoError(t, p.client.Renew(context.Background()))
			p.read(t, 1)
		}
		_, tok := token(p.server)
		refuse.Store(true)
		require.ErrorIs(t, p.client.Renew(context.Background()), ua.StatusBadSecurityChecksFailed, "Part 4 §6.1.3 Table 100")
		<-p.srvDone
		for range 4 { // the issue and the renewals
			require.Equal(t, ua.StatusOK, <-hooked)
		}
		require.Equal(t, tt.want, <-hooked)
		requireDisconnected(t, p.client)
		_, after := token(p.server)
		require.Equal(t, tok, after, "no token was issued")
		require.Error(t, p.tryRead(context.Background(), 1))
	}
}

// RemoteCertificate of a channel is the one it was opened with, whatever
// becomes of the configuration it shares with later ones.
func TestRemoteCertificate(t *testing.T) {
	_, sid := covIdentities(t, covECC)
	p := newCovPair(t, covECC, covOpts{noOpen: true})
	require.Nil(t, p.server.RemoteCertificate(), "not open")
	require.Equal(t, sid.cert, p.client.RemoteCertificate())
	p.client.cfg.RemoteCertificate = []byte{1}
	require.Equal(t, sid.cert, p.client.RemoteCertificate())
	require.NoError(t, p.client.Open(context.Background()))
	cid, _ := covIdentities(t, covECC)
	require.Equal(t, cid.cert, p.server.RemoteCertificate())
	require.Nil(t, newCovPair(t, covNone, covOpts{}).client.RemoteCertificate())
}
