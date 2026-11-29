// SPDX-License-Identifier: MIT

package opcua

import (
	"crypto/x509"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/internal/trustlist"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// TrustList makes the client validate server certificates against the whole
// of tl (OPC 10000-12 §7.8.2.8), for example one read from a GDS
// (gds.PullClient.ReadTrustList): the trusted certificates, the issuer
// certificates that complete chains, and the revocation lists of both. All
// four lists apply, whatever tl.SpecifiedLists says. Certificates given to
// [TrustedCertificates] are trusted as well. [Client.SetTrustList] replaces
// the list later.
//
// With it the client follows OPC 10000-4 §6.1.3 where [TrustedCertificates]
// alone does not:
//
//   - The chain of a certificate ends at a self-signed certificate, which
//     the server presents or a list holds; one certificate of the chain is
//     trusted. Otherwise Bad_CertificateChainIncomplete or
//     Bad_CertificateUntrusted.
//   - Neither the certificate nor an issuer is revoked:
//     Bad_CertificateRevoked, Bad_CertificateIssuerRevoked.
//   - Each CA of the chain has a current revocation list:
//     Bad_CertificateRevocationUnknown, Bad_CertificateIssuerRevocationUnknown,
//     which [TrustListValidation] suppresses. A list whose nextUpdate has
//     passed, or with a critical extension, is not current; the certificates
//     on it stay revoked.
//
// The errors of NewClient for a nil list or one that does not parse wrap
// errors.ErrInvalidSecurityConfig. Nothing is looked up online (OCSP).
func TrustList(tl *ua.TrustListDataType) Option {
	return func(cfg *Config) error {
		l, err := parseTrustList(tl)
		if err != nil {
			return err
		}
		cfg.certValidator.trustList.Store(l)
		return nil
	}
}

func parseTrustList(tl *ua.TrustListDataType) (*trustlist.List, error) {
	if tl == nil {
		return nil, fmt.Errorf("%w: no trust list", errors.ErrInvalidSecurityConfig)
	}
	l, sc := trustlist.New(tl)
	if sc != ua.StatusOK {
		return nil, fmt.Errorf("%w: trust list: %w", errors.ErrInvalidSecurityConfig, sc)
	}
	return l, nil
}

// TrustListValidation suppresses errors of the validation against the list
// of [TrustList] (OPC 10000-12 §7.8.2.10): SuppressRevocationStatusUnknown
// accepts a certificate, and SuppressIssuerRevocationStatusUnknown an issuer
// certificate, without a current revocation list of its issuer. A revoked
// certificate is refused in any case: "If a revocation list is found, this
// error may not be suppressed" (OPC 10000-4 §6.1.3).
//
// CheckRevocationStatusOffline, the default of the DataType, is always on.
// The other bits are not supported and refused.
func TrustListValidation(o ua.TrustListValidationOptions) Option {
	return func(cfg *Config) error {
		const supported = ua.TrustListValidationOptionsSuppressRevocationStatusUnknown |
			ua.TrustListValidationOptionsSuppressIssuerRevocationStatusUnknown |
			ua.TrustListValidationOptionsCheckRevocationStatusOffline
		if o&^supported != 0 {
			return fmt.Errorf("%w: trust list validation option not supported: %s", errors.ErrInvalidSecurityConfig, o&^supported)
		}
		cfg.certValidator.trustListOptions = o
		return nil
	}
}

// UntrustedCertificateHandler decides about a server certificate that is
// valid but not trusted: nil accepts it. chain is the certificate, followed
// by the issuers the server presented. See [OnUntrustedCertificate].
type UntrustedCertificateHandler func(chain []*x509.Certificate) error

// OnUntrustedCertificate makes h decide about the server certificates the
// trust list does not contain, which the client otherwise refuses: an
// application can ask its user, or compare with a pinned certificate. h is
// called when a SecureChannel is opened, on a reconnect too, and for the
// certificate of the CreateSession response, only with a certificate that is
// otherwise valid (OPC 10000-4 §6.1.3 Table 100):
//
//   - its chain is complete, up to a self-signed certificate, with valid
//     signatures, and nothing in it has expired;
//   - nothing in it is revoked by the list of [TrustList], if there is one,
//     or misses a revocation list that [TrustListValidation] does not excuse;
//   - its key usage allows the security mode;
//   - one of its host names is the host of the endpoint URL;
//   - its URI is the ApplicationUri of the server, which must be known from
//     [SecurityFromEndpoint].
//
// The client logs an accepted certificate at Warn, and its
// [PeerCertificate] is not Verified. A refusal wraps the error of h and
// Bad_CertificateUntrusted. h must be safe for concurrent use and must not
// call the Client.
func OnUntrustedCertificate(h UntrustedCertificateHandler) Option {
	return func(cfg *Config) error {
		cfg.certValidator.onUntrusted = h
		return nil
	}
}

// InsecureAcceptAnyValidCertificate accepts every server certificate that is
// valid, trusted or not: [OnUntrustedCertificate] with a handler that
// refuses none, with the checks listed there. Unlike with
// [InsecureSkipVerify] a certificate that has expired, is for another host
// or application, or is revoked is refused.
//
// This is INSECURE: anyone can make a valid certificate, so the server is
// not authenticated, and an attacker on the network path can take its place.
func InsecureAcceptAnyValidCertificate() Option {
	return OnUntrustedCertificate(func([]*x509.Certificate) error { return nil })
}

// SetTrustList replaces the list of [TrustList], or sets one, for example
// after reading it from the GDS again. Every validation from now on uses it.
// When it no longer accepts the server certificate of the current
// connection, the client closes that connection (OPC 10000-4 §6.1.7: "OPC UA
// Applications may do additional verifications between SecurityToken renews
// e.g. if the TrustList is updated from a GDS"); with AutoReconnect it then
// tries to reconnect, which the server certificate has to pass.
//
// The current list stays when tl is nil or does not parse; the error wraps
// errors.ErrInvalidSecurityConfig.
func (c *Client) SetTrustList(tl *ua.TrustListDataType) error {
	l, err := parseTrustList(tl)
	if err != nil {
		return err
	}
	c.trustMu.Lock()
	c.cfg.certValidator.trustList.Store(l)
	p := c.peer.Load()
	c.trustMu.Unlock()
	if p == nil || p.sc != c.SecureChannel() {
		return nil // not connected
	}
	if _, err := c.checkServerCertificate(p.pc.Certificate); err != nil {
		c.cfg.logger.Warn("the trust list no longer accepts the server certificate, closing the connection", "error", err)
		_ = p.sc.Close()
		// Closing a channel reports no error; this one makes the monitor
		// reconnect. One that is pending already does too.
		select {
		case c.secureChannelErrors() <- err:
		default:
		}
	}
	return nil
}

// checkPeer validates the server certificate of sc, a channel being opened,
// and records it. SetTrustList either changes the list before the check or
// finds the recorded certificate.
func (c *Client) checkPeer(sc *uasc.SecureChannel) error {
	c.trustMu.RLock()
	defer c.trustMu.RUnlock()
	verified, err := c.checkServerCertificate(c.cfg.sechan.RemoteCertificate)
	if err != nil {
		return err
	}
	c.recordPeer(sc, verified)
	return nil
}

// untrustedCertificateError is the error of validateServerCertificate for a
// certificate that is valid but not trusted, when a handler decides about it.
type untrustedCertificateError struct {
	chain []*x509.Certificate
}

func (e *untrustedCertificateError) Error() string {
	return fmt.Sprintf("opcua: server certificate validation failed: %q is not trusted", e.chain[0].Subject)
}

func (e *untrustedCertificateError) Unwrap() error { return ua.StatusBadCertificateUntrusted }

// verifyChain checks the chain and the trust of certs. It returns an
// *untrustedCertificateError for a certificate that is valid but not
// trusted, when there is a handler for it.
func (v *serverCertValidator) verifyChain(certs []*x509.Certificate) error {
	list := v.trustList.Load()
	o := trustlist.Options{
		Trusted:                         v.trustedCertsList,
		AcceptUntrusted:                 v.onUntrusted != nil,
		SuppressRevocationUnknown:       v.trustListOptions&ua.TrustListValidationOptionsSuppressRevocationStatusUnknown != 0,
		SuppressIssuerRevocationUnknown: v.trustListOptions&ua.TrustListValidationOptionsSuppressIssuerRevocationStatusUnknown != 0,
	}
	if list == nil {
		err := v.verifyTrusted(certs)
		if err == nil || v.onUntrusted == nil {
			return err
		}
		// Without a trust list there are no revocation lists to check.
		list, _ = trustlist.New(&ua.TrustListDataType{})
		o.SuppressRevocationUnknown, o.SuppressIssuerRevocationUnknown = true, true
	}
	trusted, err := list.VerifyPeer(certs, o)
	if err != nil {
		return fmt.Errorf("opcua: server certificate validation failed: %w: %w", errors.ErrInvalidCertificate, err)
	}
	if !trusted {
		return &untrustedCertificateError{chain: certs}
	}
	return nil
}

// checkServerCertificate validates a server certificate, and asks the
// handler about one that is valid but not trusted. It reports whether the
// certificate was verified against the trust list.
func (c *Client) checkServerCertificate(der []byte) (bool, error) {
	mode := c.cfg.sechan.SecurityMode
	err := c.cfg.validateServerCertificate(der, mode)
	var untrusted *untrustedCertificateError
	if !errors.As(err, &untrusted) {
		return err == nil && !c.cfg.certValidator.insecureSkipVerify, err
	}
	leaf := untrusted.chain[0]
	if c.cfg.certValidator.serverApplicationURI == "" {
		return false, fmt.Errorf("%w; it cannot be accepted: the ApplicationUri of the server is unknown, see SecurityFromEndpoint: %w", err, ua.StatusBadCertificateURIInvalid)
	}
	if endpoint := c.endpoint(); !hasHostName(leaf, endpoint) {
		return false, fmt.Errorf("%w; it cannot be accepted: it is not for the host of %s: %w", err, endpoint, ua.StatusBadCertificateHostNameInvalid)
	}
	if herr := c.cfg.certValidator.onUntrusted(slices.Clone(untrusted.chain)); herr != nil {
		return false, fmt.Errorf("%w: %w", err, herr)
	}
	c.cfg.logger.Warn("accepting a server certificate that is not trusted", "subject", leaf.Subject.String())
	return false, nil
}

// hasHostName reports whether the host of the endpoint URL is one of the
// HostNames specified in the certificate (OPC 10000-4 §6.1.3 Table 100, Host
// Name), its DNS names and IP addresses.
func hasHostName(c *x509.Certificate, endpoint string) bool {
	u, err := url.Parse(endpoint)
	if err != nil || u.Hostname() == "" {
		return false
	}
	host := u.Hostname()
	if ip := net.ParseIP(host); ip != nil && slices.ContainsFunc(c.IPAddresses, ip.Equal) {
		return true
	}
	return slices.ContainsFunc(c.DNSNames, func(n string) bool { return strings.EqualFold(n, host) })
}
