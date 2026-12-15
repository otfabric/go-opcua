// SPDX-License-Identifier: MIT

package opcua

import (
	"bytes"
	"context"
	"crypto/x509"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/internal/callback"
	"github.com/otfabric/go-opcua/internal/trustlist"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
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
// error may not be suppressed" (OPC 10000-4 §6.1.3). The client logs what it
// suppresses at Warn.
//
// CheckRevocationStatusOffline, the default of the DataType, is always on.
// The other bits are not supported and refused.
func TrustListValidation(o ua.TrustListValidationOptions) Option {
	return func(cfg *Config) error {
		v, err := trustlist.ParseValidation(o)
		if err != nil {
			return fmt.Errorf("%w: %w", errors.ErrInvalidSecurityConfig, err)
		}
		cfg.certValidator.trustListOptions = v
		return nil
	}
}

// CAFlagPolicy is what the client does with a server certificate whose cA
// flag is TRUE, see [ServerCertificateCAFlag].
type CAFlagPolicy uint8

// The values of [CAFlagPolicy].
const (
	// CAFlagAcceptWithRevocation accepts a server certificate with the cA
	// flag TRUE, subject to the other checks, when its revocation is checked:
	// the client has a [TrustList] and [TrustListValidation] does not
	// suppress SuppressRevocationStatusUnknown. Otherwise it is refused. The
	// default.
	CAFlagAcceptWithRevocation CAFlagPolicy = iota
	// CAFlagAccept accepts it also when its revocation is not checked
	// ([TrustedCertificates] alone, or with SuppressRevocationStatusUnknown),
	// as before v1.53.0. OPC 10000-6 §6.2.2 Table 50 recommends against it.
	CAFlagAccept
	// CAFlagRefuse refuses it: backward interoperability is disabled.
	CAFlagRefuse
)

// ServerCertificateCAFlag sets what the client does with a server application
// instance certificate whose basicConstraints have the cA flag TRUE: "The cA
// flag shall be FALSE for any ApplicationInstance Certificate, however, TRUE
// shall be accepted to ensure backward interoperability when validating
// ApplicationInstance Certificates, if revocation checks are enabled. If
// revocation checks are disabled then a Certificate with the cA flag set to
// TRUE should not be accepted. It should be possible to disable backward
// interoperability in configuration" (OPC 10000-6 §6.2.2 Table 50). The default
// is [CAFlagAcceptWithRevocation].
//
// A certificate it refuses is Bad_CertificateUseNotAllowed. One it accepts is
// logged at Warn ("If an application accepts an ApplicationInstance Certificate
// with cA flag set to TRUE, it shall write a warning to the log") and reported
// as SecurityEventCertificateWarning. It is never an issuer: a certificate
// that it, or another application instance certificate, signed is refused
// (Bad_CertificateIssuerUseNotAllowed), whether it is trusted or not.
func ServerCertificateCAFlag(p CAFlagPolicy) Option {
	return func(cfg *Config) error {
		if p > CAFlagRefuse {
			return fmt.Errorf("%w: CAFlagPolicy %d", errors.ErrInvalidSecurityConfig, p)
		}
		cfg.certValidator.caFlag = p
		return nil
	}
}

// StrictServerCertificateUsage makes the client refuse a server certificate
// for every error of the step Certificate Usage (OPC 10000-4 §6.1.3 Table
// 100), also those that may be suppressed.
//
// The client validates the uses of the application instance certificate of
// the server against OPC 10000-6 §6.2.2 Table 50: RSA keyUsage
// digitalSignature, nonRepudiation, keyEncipherment and dataEncipherment and
// extendedKeyUsage serverAuth (or anyExtendedKeyUsage); ECC keyUsage
// digitalSignature; self-signed also keyCertSign. Each certificate that issued
// it in its chain is a CA certificate with keyCertSign and cRLSign (RFC 5280).
// "This error may be suppressed unless the Certificate indicates that the usage
// is mandatory": these are always refused, with Bad_CertificateUseNotAllowed
// or, for an issuer, Bad_CertificateIssuerUseNotAllowed:
//
//   - a critical keyUsage or extendedKeyUsage that lacks a use the table asks
//     for;
//   - a keyUsage, critical or not, without digitalSignature or, RSA,
//     keyEncipherment: the SecureChannel signs with the key and encrypts the
//     OpenSecureChannel messages with an RSA key, "even if the SecurityMode is
//     Sign" (OPC 10000-6 §6.7.4);
//   - an issuer that is an application instance certificate (one with a URI in
//     its subjectAltName) or a CA certificate without keyCertSign.
//
// The others, a non-critical extension that lacks a use or a missing
// extension, are suppressed by default: the certificate is accepted, and each
// error is logged at Warn and reported as SecurityEventCertificateWarning.
// With this option they refuse the certificate too.
func StrictServerCertificateUsage() Option {
	return func(cfg *Config) error {
		cfg.certValidator.strictUsage = true
		return nil
	}
}

// DefaultUntrustedCertificateWait is how long the client waits for a decision
// of the UntrustedCertificateHandler by default.
const DefaultUntrustedCertificateWait = 30 * time.Second

// UntrustedCertificateWait sets how long the client waits for a decision of
// the handler of [OnUntrustedCertificate] before it refuses the certificate.
// It must be positive.
func UntrustedCertificateWait(d time.Duration) Option {
	return func(cfg *Config) error {
		if d <= 0 {
			return fmt.Errorf("opcua: UntrustedCertificateWait: not positive: %v", d)
		}
		cfg.certValidator.untrustedWait = d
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
// called when a SecureChannel is opened, on a reconnect too, when its
// SecurityToken is renewed (by default every 45 minutes, see [Lifetime]) and as
// often on opc.https, which has none, by [Client.SetTrustList], and for the certificate of the CreateSession
// response, only with a certificate that is otherwise valid (OPC 10000-4
// §6.1.3 Table 100):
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
// call the Client. While it decides about a renewal the connection goes on
// with the SecurityToken in use, which has a quarter of its lifetime left.
//
// h runs on a goroutine of the client, without a lock of the client held,
// and is waited for at most [UntrustedCertificateWait] (default
// [DefaultUntrustedCertificateWait]) and as long as the context of Connect
// allows: a handler that has not decided then refuses the certificate
// (Bad_Timeout); it keeps running and its answer is discarded. At most 4 run
// at a time and another certificate is refused meanwhile
// (Bad_ResourceUnavailable): a handler that does not return holds its slot
// until it does, and four of them refuse every certificate, on a reconnect
// too. When [Client.SetTrustList] changes the list while h decides, the
// certificate is checked again with the new list, and h may be asked again
// about it; after 3 changes the certificate is refused. A handler that
// panics refuses the certificate; the panic is recovered and logged, and the
// error wraps errors.ErrCallbackPanicked. A handler that ends its goroutine
// (runtime.Goexit) refuses it too, with errors.ErrCallbackExited.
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

// VerifyServerHostName makes the client refuse a server certificate that does
// not name the host of the endpoint URL: "The HostName in the URL used to
// connect to the Server shall be the same as one of the HostNames specified in
// the Certificate" (OPC 10000-4 §6.1.3 Table 100). It applies to every
// validation of the certificate, also those of a reconnect and a renewal, with
// Bad_CertificateHostNameInvalid, and not with SecurityMode None or
// [InsecureSkipVerify].
//
// By default the client suppresses this error, as the clause allows, and knows
// the server by its ApplicationUri ([SecurityFromEndpoint]). Use the option when
// that comes from GetEndpoints alone, which is not secured, and is not compared
// with one the application knows.
func VerifyServerHostName() Option {
	return func(cfg *Config) error {
		cfg.certValidator.hostName = true
		return nil
	}
}

// SetTrustList replaces the list of [TrustList], or sets one, for example
// after reading it from the GDS again. The whole list is replaced at once:
// every validation uses either the old or the new one, and those from now on
// the new one, of a new connection and of the renewal of a SecurityToken
// ("ApplicationInstanceCertificates verification shall be executed every
// time the SecurityToken is renewed for a SecureChannel", OPC 10000-4
// §6.1.7).
//
// When it no longer accepts the server certificate of the current
// connection, the client closes that connection (§6.1.7: "OPC UA
// Applications may do additional verifications between SecurityToken renews
// e.g. if the TrustList is updated from a GDS"); with AutoReconnect it then
// tries to reconnect, which the server certificate has to pass. A renewal
// that finds the certificate no longer valid does the same, and on opc.https,
// which has none, the check at that rate.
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
	c.recheckOrClose(c.mctx, p.sc, p.pc.Certificate)
	return nil
}

// recheckOrClose validates der, the server certificate of sc, again, and
// closes sc when it is refused. It reports whether sc stays.
func (c *Client) recheckOrClose(ctx context.Context, sc *uasc.SecureChannel, der []byte) bool {
	if err := c.recheckPeer(ctx, der); err != nil {
		c.closeRefused(sc, err)
		return false
	}
	return true
}

// closeRefused closes sc, the channel of the client, whose server certificate
// is no longer accepted.
func (c *Client) closeRefused(sc *uasc.SecureChannel, err error) {
	c.cfg.logger.Warn("the server certificate is no longer accepted, closing the connection", "error", err)
	// Not the errors of the channel of the client now: a reconnect may have
	// replaced sc.
	p := c.peer.Load()
	_ = sc.Close()
	if p == nil || p.sc != sc {
		return
	}
	// Closing a channel reports no error; this one makes the monitor
	// reconnect. One that is pending already does too.
	select {
	case p.errs <- err:
	default:
	}
}

// watchPeer validates the server certificate of the sessions of sc, a channel
// of opc.https with a security policy, as often as the SecurityToken of
// another one is renewed: "If the SecureChannel does not use
// ApplicationInstanceCertificates, the OPC UA Application should execute
// ApplicationInstanceCertificate checks for the Session at a rate used for
// SecureChannel renewals" (OPC 10000-4 §6.1.7), after 75 % of the lifetime. It
// does not matter for how long TLS connections are kept.
func (c *Client) watchPeer(sc *uasc.SecureChannel) {
	if !sc.IsHTTPS() || sc.SecurityMode() == ua.MessageSecurityModeNone {
		return
	}
	lifetime := time.Duration(c.cfg.sechan.Lifetime) * time.Millisecond
	if lifetime == 0 {
		lifetime = time.Hour // the default
	}
	go func() {
		t := time.NewTicker(lifetime * 3 / 4)
		defer t.Stop()
		for {
			select {
			case <-sc.Disconnected():
				return
			case <-t.C:
			}
			if p := c.peer.Load(); p != nil && p.sc == sc && c.SecureChannel() == sc {
				if !c.recheckOrClose(c.mctx, sc, p.pc.Certificate) {
					return
				}
			}
		}
	}()
}

// sentChannelCertificate reports whether der, the server certificate of a
// CreateSession response on sc, is the one the client opened sc with, or need
// not be: a channel without security uses none, and on opc.https it "may be
// different" (OPC 10000-4 §6.1.8).
func sentChannelCertificate(sc *uasc.SecureChannel, der []byte) bool {
	return sc.SecurityMode() == ua.MessageSecurityModeNone || sc.IsHTTPS() ||
		trustlist.SameCertificate(der, sc.RemoteCertificate())
}

// checkSessionPeer validates der, the server certificate of a CreateSession
// response on sc. On opc.https it is the one the server proved the key of, and
// not necessarily that of the endpoint ("The Client and Server SecureChannel
// Certificates may be different", OPC 10000-4 §6.1.8): it is recorded as that
// of the peer, which is validated again.
func (c *Client) checkSessionPeer(ctx context.Context, sc *uasc.SecureChannel, der []byte) error {
	var verified bool
	return c.withTrustList(func() (err error) {
		verified, err = c.checkServerCertificate(ctx, der)
		return err
	}, func() {
		if !sc.IsHTTPS() {
			return
		}
		// Not on a channel that is no longer the one of the client: what it
		// has recorded is of the channel that replaced it.
		for p := c.peer.Load(); p != nil && p.sc == sc; p = c.peer.Load() {
			if c.peer.CompareAndSwap(p, &channelPeer{sc: sc, errs: p.errs, pc: c.peerCertificate(der, verified)}) {
				break
			}
		}
	})
}

// maxTrustChecks bounds the checks of one certificate that SetTrustList
// makes stale by replacing the list while they run. A limit of this library.
const maxTrustChecks = 3

// errTrustListChanged is the error of a check that SetTrustList made stale
// maxTrustChecks times.
var errTrustListChanged = fmt.Errorf("opcua: the trust list changed while the server certificate was checked: %w", ua.StatusBadCertificateUntrusted)

// withTrustList runs check, which validates server certificates and may ask
// the UntrustedCertificateHandler, without trustMu, and then apply, which
// records the result, under trustMu if the trust list is still the one
// check used; otherwise check runs again. SetTrustList either replaces the
// list before apply or finds what apply recorded. No lock is held while the
// handler of the application runs (design callback-isolation §11.2).
func (c *Client) withTrustList(check func() error, apply func()) error {
	for range maxTrustChecks {
		l := c.cfg.certValidator.trustList.Load()
		if err := check(); err != nil {
			return err
		}
		c.trustMu.RLock()
		if c.cfg.certValidator.trustList.Load() == l {
			apply()
			c.trustMu.RUnlock()
			return nil
		}
		c.trustMu.RUnlock()
	}
	return errTrustListChanged
}

// checkPeer validates the server certificate of sc, a channel being opened.
func (c *Client) checkPeer(ctx context.Context) (verified bool, err error) {
	return c.checkServerCertificate(ctx, c.cfg.sechan.RemoteCertificate)
}

// recheckPeer validates der, the server certificate of a connection, again:
// with a new trust list, or because its SecurityToken is renewed (OPC 10000-4
// §6.1.7). It is the validation of a new connection.
func (c *Client) recheckPeer(ctx context.Context, der []byte) error {
	var verified bool
	return c.withTrustList(func() (err error) {
		verified, err = c.checkServerCertificate(ctx, der)
		return err
	}, func() {
		// The trust list may have lost, or gained, a certificate an
		// UntrustedCertificateHandler accepts.
		if p := c.peer.Load(); p != nil && bytes.Equal(p.pc.Certificate, der) && p.pc.Verified != verified {
			c.peer.CompareAndSwap(p, &channelPeer{sc: p.sc, errs: p.errs, pc: c.peerCertificate(der, verified)})
		}
	})
}

// sessionCheck is the validation of the server certificate of the session
// of the client for a new channel of opc.https that takes it over, unless it
// is the one validated for the channel (s is nil then).
type sessionCheck struct {
	s        *Session
	verified bool
	err      error
}

// checkSession makes the sessionCheck of the session of the client.
func (c *Client) checkSession(ctx context.Context) sessionCheck {
	s := c.Session()
	if s == nil || bytes.Equal(c.cfg.sechan.RemoteCertificate, s.serverCertificate) {
		return sessionCheck{}
	}
	verified, err := c.checkServerCertificate(ctx, s.serverCertificate)
	return sessionCheck{s: s, verified: verified, err: err}
}

// applySessionCheck records the sessionCheck r for sc. The session does not
// go on when it is refused: the client creates a new one. The caller holds
// trustMu.
func (c *Client) applySessionCheck(r sessionCheck, sc *uasc.SecureChannel, errs chan error) {
	switch {
	case r.s == nil:
	case r.err != nil:
		c.cfg.logger.Warn("the server certificate of the session is no longer accepted", "error", r.err)
		// The check ran without a lock: drop the session only if it is
		// still the one of the client.
		if c.Session() == r.s {
			// The check ran without a lock: drop the session only if it is
			// still the one of the client.
			if c.Session() == r.s {
				c.dropSession(r.s)
			}
		}
	default:
		c.peer.Store(&channelPeer{sc: sc, errs: errs, pc: c.peerCertificate(r.s.serverCertificate, r.verified)})
	}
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

// verifyChain checks the chain and the trust of certs, and makes the other
// steps of o. It returns an *untrustedCertificateError for a certificate that
// is valid but not trusted, when there is a handler for it.
func (v *serverCertValidator) verifyChain(certs []*x509.Certificate, o trustlist.Options) error {
	list := v.trustList.Load()
	o.Now, o.Trusted, o.AcceptUntrusted = v.time(), v.trustedCertsList, v.onUntrusted != nil
	if list == nil {
		err := v.verifyTrusted(certs, o)
		if err == nil || v.onUntrusted == nil {
			return err
		}
		// Without a trust list there are no revocation lists to check: a
		// missing one is not reported.
		list, _ = trustlist.New(&ua.TrustListDataType{})
		o.SuppressRevocationUnknown, o.SuppressIssuerRevocationUnknown = true, true
		report := o.OnSuppressed
		o.OnSuppressed = func(err error) {
			if report != nil && !errors.Is(err, ua.StatusBadCertificateRevocationUnknown) && !errors.Is(err, ua.StatusBadCertificateIssuerRevocationUnknown) {
				report(err)
			}
		}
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

// time returns the time of a validation.
func (v *serverCertValidator) time() time.Time {
	if v.now != nil {
		return v.now()
	}
	return time.Now()
}

// securityFailures are the StatusCodes of a server certificate that is not
// accepted (OPC 10000-4 §6.1.3 Table 100), and of a message that cannot be
// verified.
var securityFailures = []ua.StatusCode{
	ua.StatusBadSecurityChecksFailed,
	ua.StatusBadCertificateInvalid,
	ua.StatusBadCertificateChainIncomplete,
	ua.StatusBadCertificatePolicyCheckFailed,
	ua.StatusBadCertificateUntrusted,
	ua.StatusBadCertificateTimeInvalid,
	ua.StatusBadCertificateIssuerTimeInvalid,
	ua.StatusBadCertificateHostNameInvalid,
	ua.StatusBadCertificateURIInvalid,
	ua.StatusBadCertificateUseNotAllowed,
	ua.StatusBadCertificateIssuerUseNotAllowed,
	ua.StatusBadCertificateRevocationUnknown,
	ua.StatusBadCertificateIssuerRevocationUnknown,
	ua.StatusBadCertificateRevoked,
	ua.StatusBadCertificateIssuerRevoked,
}

// isSecurityFailure reports whether err, of a connection or of an attempt to
// open one, is about the security of the server: its certificate, or the
// cryptography of the messages.
func isSecurityFailure(err error) bool {
	if errors.Is(err, errors.ErrInvalidCertificate) || errors.Is(err, errors.ErrNoCertificate) {
		return true
	}
	var (
		invalid x509.CertificateInvalidError
		unknown x509.UnknownAuthorityError
		status  ua.StatusCode
	)
	if errors.As(err, &invalid) || errors.As(err, &unknown) {
		return true
	}
	if !errors.As(err, &status) {
		return false
	}
	return slices.Contains(securityFailures, status)
}

// refetchAfter reports whether the client fetches the certificate of the
// server again after err. A client that validates no certificate
// (InsecureSkipVerify) authenticates its server by the certificate it was
// given, if at all, and has nothing to accept another one by.
func (c *Client) refetchAfter(err error) bool {
	return !c.cfg.certValidator.insecureSkipVerify && isSecurityFailure(err)
}

// securityInfo is what a client connects to its server with.
type securityInfo struct {
	certificate []byte
	thumbprint  []byte
	endpoints   *endpointList // nil without a list to compare
}

// refetchServerCertificate does what OPC 10000-4 §6.7 asks of a client that
// cannot re-establish a connection: "In case of security failures, the Client
// shall use the GetEndpoints Service to fetch the most up to date security
// information from the Server". The next connection uses the certificate of
// the endpoint with the security of this client, if there is one that is a
// candidate (checkCandidate), and validates it as any other. Only a CreateSession
// that succeeds makes it the one the client keeps (keepCandidate). The caller
// has closed the SecureChannel that used the last one.
func (c *Client) refetchServerCertificate(ctx context.Context) {
	c.dropCandidate()
	eps, err := c.refetchEndpoints(ctx)
	if err != nil {
		c.cfg.logger.Debug("fetching the endpoints after a security failure failed", "error", err)
		return
	}
	c.useRefetched(eps)
}

// useRefetched makes eps, and the certificate of the one with the security of
// this client, what the next connection uses, as a candidate. Anything can
// have changed them on the way: they came over a channel without security.
func (c *Client) useRefetched(eps []*ua.EndpointDescription) {
	sechan := c.cfg.sechan
	trusted := &securityInfo{certificate: sechan.RemoteCertificate, thumbprint: sechan.Thumbprint, endpoints: c.discoveredEndpoints.Load()}
	if sechan.SecurityMode == ua.MessageSecurityModeNone {
		// Nothing authenticates the server, and no certificate is used.
		c.trusted = trusted
		c.useRefetchedEndpoints(eps)
		return
	}
	i := slices.IndexFunc(eps, func(ep *ua.EndpointDescription) bool {
		return ep != nil && ep.SecurityPolicyURI == sechan.SecurityPolicyURI && ep.SecurityMode == sechan.SecurityMode && len(ep.ServerCertificate) > 0
	})
	if i < 0 {
		c.cfg.logger.Debug("no endpoint fetched after a security failure has the security of the client")
		return
	}
	der := eps[i].ServerCertificate
	if err := c.checkCandidate(der); err != nil {
		c.cfg.logger.Warn("refusing the server certificate fetched after a security failure", "error", err)
		return
	}
	c.trusted = trusted
	c.useRefetchedEndpoints(eps)
	sechan.RemoteCertificate, sechan.Thumbprint = der, uapolicy.Thumbprint(der)
}

// checkCandidate reports why the client does not connect with der, a server
// certificate from GetEndpoints without security. It has to be for the
// application the client knows, by its configuration or by a connection that
// was authenticated, and for the host of the endpoint, and to pass the
// validation of every connection. A certificate that is only not trusted is
// left to the handler the connection asks (OnUntrustedCertificate). It
// holds no lock while it validates: a trust list set meanwhile has it check
// again (withTrustList).
func (c *Client) checkCandidate(der []byte) error {
	if c.cfg.certValidator.applicationURI() == "" {
		return fmt.Errorf("the ApplicationUri of the server is unknown, see SecurityFromEndpoint: %w", ua.StatusBadCertificateURIInvalid)
	}
	// Validated without trustMu, against a trust list that was current.
	err := c.withTrustList(func() error {
		var untrusted *untrustedCertificateError
		if err := c.cfg.validateServerCertificate(der, c.cfg.sechan.SecurityMode); err != nil && !errors.As(err, &untrusted) {
			return err
		}
		return nil
	}, func() {})
	if err != nil {
		return err
	}
	return checkHostName(der, c.endpoint())
}

// dropCandidate goes back to what the client connected with before it took a
// candidate that no CreateSession verified.
func (c *Client) dropCandidate() {
	t := c.trusted
	if t == nil {
		return
	}
	c.trusted = nil
	c.cfg.sechan.RemoteCertificate, c.cfg.sechan.Thumbprint = t.certificate, t.thumbprint
	c.discoveredEndpoints.Store(t.endpoints)
}

// keepCandidate keeps the candidate: a CreateSession verified it.
func (c *Client) keepCandidate() { c.trusted = nil }

// recordApplication records the application of the server certificate der,
// which the client validated and the server proved to own the key of, unless
// the client already knows it. A certificate names one ApplicationUri (OPC
// 10000-6 §6.2.2); one with several tells none.
func (c *Client) recordApplication(der []byte) {
	v := &c.cfg.certValidator
	if v.insecureSkipVerify || c.cfg.sechan.SecurityMode == ua.MessageSecurityModeNone || v.applicationURI() != "" {
		return
	}
	leaf, err := uapolicy.LeafCertificate(der)
	if err != nil || len(leaf.URIs) != 1 {
		return
	}
	uri := leaf.URIs[0].String()
	v.provenURI.CompareAndSwap(nil, &uri)
}

// applicationURI is the ApplicationUri server certificates have to be for:
// the one of the configuration or else the one a server has proved to be,
// empty while the client knows none.
func (v *serverCertValidator) applicationURI() string {
	if v.serverApplicationURI != "" {
		return v.serverApplicationURI
	}
	if uri := v.provenURI.Load(); uri != nil {
		return *uri
	}
	return ""
}

// checkServerCertificate validates a server certificate, and asks the
// handler about one that is valid but not trusted. It reports whether the
// certificate was verified against the trust list.
func (c *Client) checkServerCertificate(ctx context.Context, der []byte) (bool, error) {
	verified, err := c.validateServer(ctx, der)
	c.observeCertificate(der, verified, err)
	return verified, err
}

// validateServer is checkServerCertificate without the security event.
func (c *Client) validateServer(ctx context.Context, der []byte) (bool, error) {
	mode := c.cfg.sechan.SecurityMode
	warnings, err := c.cfg.checkServerCertificate(der, mode)
	var untrusted *untrustedCertificateError
	if v := &c.cfg.certValidator; err == nil && v.hostName && !v.insecureSkipVerify && mode != ua.MessageSecurityModeNone {
		err = checkHostName(der, c.endpoint())
	}
	if !errors.As(err, &untrusted) {
		if err == nil {
			c.warnCertificate(der, warnings)
		}
		return err == nil && !c.cfg.certValidator.insecureSkipVerify, err
	}
	leaf := untrusted.chain[0]
	if c.cfg.certValidator.serverApplicationURI == "" {
		return false, fmt.Errorf("%w; it cannot be accepted: the ApplicationUri of the server is unknown, see SecurityFromEndpoint: %w", err, ua.StatusBadCertificateURIInvalid)
	}
	if endpoint := c.endpoint(); !hasHostName(leaf, endpoint) {
		return false, fmt.Errorf("%w; it cannot be accepted: it is not for the host of %s: %w", err, endpoint, ua.StatusBadCertificateHostNameInvalid)
	}
	if herr := c.askUntrusted(ctx, slices.Clone(untrusted.chain)); herr != nil {
		return false, fmt.Errorf("%w: %w", err, herr)
	}
	c.cfg.logger.Warn("accepting a server certificate that is not trusted", "subject", leaf.Subject.String())
	c.warnCertificate(der, warnings)
	return false, nil
}

// warnCertificate logs each warning about the server certificate der, which
// the client accepted: the errors that were suppressed ("Suppressed
// validation errors are always reported", OPC 10000-4 §6.1.3) and its cA
// flag TRUE (OPC 10000-6 §6.2.2 Table 50), and reports it as a
// SecurityEventCertificateWarning.
func (c *Client) warnCertificate(der []byte, warnings []error) {
	for _, w := range warnings {
		c.cfg.logger.Warn("server certificate accepted with a warning", "error", w)
		if c.secq != nil {
			var st ua.StatusCode
			_ = errors.As(w, &st)
			c.security(ClientSecurityEvent{Kind: SecurityEventCertificateWarning, Status: st, Reason: w.Error(), CertificateThumbprint: certificateThumbprint(der)})
		}
	}
}

// maxUntrustedDecisions is the number of decisions of the
// UntrustedCertificateHandler that run at a time, those abandoned after
// UntrustedCertificateWait included. A limit of this library.
const maxUntrustedDecisions = 4

// decisions returns the executor of the UntrustedCertificateHandler, created
// on first use, nil after Close.
func (c *Client) decisions() *callback.Executor {
	c.decideMu.Lock()
	defer c.decideMu.Unlock()
	if c.decideClosed {
		return nil
	}
	if c.decide == nil {
		wait := c.cfg.certValidator.untrustedWait
		if wait <= 0 {
			wait = DefaultUntrustedCertificateWait
		}
		c.decide = callback.New(callback.NewAccount(map[callback.Category]callback.Budget{
			callback.Authorization: {Workers: maxUntrustedDecisions, Limit: wait},
		}), callback.Config{})
	}
	return c.decide
}

// closeDecisions closes the executor of the UntrustedCertificateHandler and
// keeps a new one from being created. It waits for a handler that still
// decides at most as long as ctx allows and the shutdown bound of the
// executor.
func (c *Client) closeDecisions(ctx context.Context) {
	c.decideMu.Lock()
	e := c.decide
	c.decideClosed = true
	c.decideMu.Unlock()
	if e != nil {
		_ = e.Close(ctx)
	}
}

// askUntrusted asks the UntrustedCertificateHandler about chain, on a
// goroutine of the executor, at most UntrustedCertificateWait. Anything but
// an answer refuses the certificate.
func (c *Client) askUntrusted(ctx context.Context, chain []*x509.Certificate) error {
	e := c.decisions()
	if e == nil {
		return fmt.Errorf("opcua: the client is closed: %w", ua.StatusBadCertificateUntrusted)
	}
	var panicked any
	o := e.Do(ctx, callback.Authorization, "UntrustedCertificateHandler", "", func(context.Context) (err error) {
		defer func() {
			if r := recover(); r != nil {
				panicked = r
				panic(r) // counted by the executor
			}
		}()
		return c.cfg.certValidator.onUntrusted(chain)
	})
	switch o.Kind {
	case callback.Done:
		return o.Err
	case callback.Panicked:
		c.logCallbackPanic("UntrustedCertificateHandler", panicked)
		return fmt.Errorf("%w: %v", errors.ErrCallbackPanicked, panicked)
	case callback.Exited:
		c.cfg.logger.Error("the UntrustedCertificateHandler ended its goroutine, refusing the certificate", "error", errors.ErrCallbackExited)
		return errors.ErrCallbackExited
	case callback.TimedOut:
		c.cfg.logger.Error("the UntrustedCertificateHandler did not decide in time, refusing the certificate; it keeps a decision slot until it returns",
			"slots", maxUntrustedDecisions)
		return fmt.Errorf("opcua: the UntrustedCertificateHandler did not decide in time: %w", ua.StatusBadTimeout)
	case callback.Cancelled:
		return fmt.Errorf("opcua: stopped waiting for the UntrustedCertificateHandler: %w: %w", o.Err, ua.StatusBadCertificateUntrusted)
	default: // Rejected, Closed
		return fmt.Errorf("opcua: the UntrustedCertificateHandler is busy: %w: %w", o.Err, ua.StatusBadResourceUnavailable)
	}
}

// checkHostName checks that the certificate der is for the host of the endpoint
// URL.
func checkHostName(der []byte, endpoint string) error {
	if leaf, err := uapolicy.LeafCertificate(der); err != nil || !hasHostName(leaf, endpoint) {
		return fmt.Errorf("the certificate is not for the host of %s: %w", endpoint, ua.StatusBadCertificateHostNameInvalid)
	}
	return nil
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
