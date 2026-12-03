// SPDX-License-Identifier: MIT

package server

import (
	"errors"
	"fmt"

	"github.com/otfabric/go-opcua/internal/trustlist"
)

// CAFlagPolicy is what the server does with a client application instance
// certificate whose cA flag is TRUE, see [WithClientCertificateCAFlag].
type CAFlagPolicy uint8

// The values of [CAFlagPolicy].
const (
	// CAFlagAcceptWithRevocation accepts a client certificate with the cA
	// flag TRUE, subject to the other checks, when its revocation is checked:
	// unless [WithTrustListValidation], or the validation options of the
	// DefaultApplicationGroup of push management, suppress
	// SuppressRevocationStatusUnknown. Otherwise it is refused. The default.
	CAFlagAcceptWithRevocation CAFlagPolicy = iota
	// CAFlagAccept accepts it also when its revocation is not checked, as
	// before v1.53.0. OPC 10000-6 §6.2.2 Table 50 recommends against it.
	CAFlagAccept
	// CAFlagRefuse refuses it: backward interoperability is disabled.
	CAFlagRefuse
)

// WithClientCertificateCAFlag sets what the server does with a client
// application instance certificate whose basicConstraints have the cA flag
// TRUE: "The cA flag shall be FALSE for any ApplicationInstance Certificate,
// however, TRUE shall be accepted to ensure backward interoperability when
// validating ApplicationInstance Certificates, if revocation checks are
// enabled. If revocation checks are disabled then a Certificate with the cA
// flag set to TRUE should not be accepted. It should be possible to disable
// backward interoperability in configuration" (OPC 10000-6 §6.2.2 Table 50).
// The default is [CAFlagAcceptWithRevocation].
//
// A certificate it refuses is Bad_CertificateUseNotAllowed, which the client
// is told. One it accepts is logged at Warn ("If an application accepts an
// ApplicationInstance Certificate with cA flag set to TRUE, it shall write a
// warning to the log") and reported as a SecurityCertificateWarning. It is
// never an issuer: a certificate that it, or another application instance
// certificate, signed is refused (Bad_CertificateIssuerUseNotAllowed),
// whether it is trusted or not.
//
// It applies to the validation against the trust list of the server
// ([WithClientTrustList], [WithClientCertificateTrustList], the empty one of a
// server without them, the DefaultApplicationGroup of [WithPushManagement]).
// New fails when it is combined with [WithClientCertificateValidator], which
// decides for itself, or [WithInsecureAcceptUntrustedClientCertificates].
func WithClientCertificateCAFlag(p CAFlagPolicy) Option {
	return func(s *serverConfig) error {
		if p > CAFlagRefuse {
			return fmt.Errorf("server: WithClientCertificateCAFlag: CAFlagPolicy %d", p)
		}
		s.clientCAFlag, s.clientUsageSet = p, true
		return nil
	}
}

// WithStrictClientCertificateUsage makes the server refuse a client
// application instance certificate for every error of the step Certificate
// Usage (OPC 10000-4 §6.1.3 Table 100), also those that may be suppressed.
//
// The server validates the uses of the application instance certificate of a
// client against OPC 10000-6 §6.2.2 Table 50: RSA keyUsage digitalSignature,
// nonRepudiation, keyEncipherment and dataEncipherment and extendedKeyUsage
// clientAuth (or anyExtendedKeyUsage); ECC keyUsage digitalSignature;
// self-signed also keyCertSign. Each certificate that issued it in its chain is
// a CA certificate with keyCertSign and cRLSign (RFC 5280). "This error may be
// suppressed unless the Certificate indicates that the usage is mandatory":
// these are always refused, with Bad_CertificateUseNotAllowed or, for an
// issuer, Bad_CertificateIssuerUseNotAllowed, which the client is told:
//
//   - a critical keyUsage or extendedKeyUsage that lacks a use the table asks
//     for (crypto/x509 marks keyUsage critical: a self-signed certificate made
//     with x509.CreateCertificate needs x509.KeyUsageCertSign);
//   - a keyUsage, critical or not, without digitalSignature or, RSA,
//     keyEncipherment: the SecureChannel signs with the key and encrypts the
//     OpenSecureChannel messages with an RSA key, "even if the SecurityMode is
//     Sign" (OPC 10000-6 §6.7.4);
//   - an issuer that is an application instance certificate (one with a URI in
//     its subjectAltName) or a CA certificate without keyCertSign.
//
// The others, a non-critical extension that lacks a use or a missing
// extension, are suppressed by default: the certificate is accepted, and each
// error is logged at Warn, reported as an AuditCertificateMismatchEventType with
// Status TRUE ([WithAuditing]) and as a SecurityCertificateWarning. With this
// option they refuse the certificate too.
//
// It applies where [WithClientCertificateCAFlag] does, and New fails where
// that fails.
func WithStrictClientCertificateUsage() Option {
	return func(s *serverConfig) error {
		s.strictClientUsage, s.clientUsageSet = true, true
		return nil
	}
}

// clientOptions are the options of the validation of a client application
// instance certificate against the trust list of the server: those of
// WithTrustListValidation, and the step Certificate Usage of the certificate of
// a Client (OPC 10000-4 §6.1.3 Table 100, OPC 10000-6 §6.2.2 Table 50).
func (s *serverConfig) clientOptions() trustlist.Options {
	o := s.trustListOptions
	o.Peer, o.Usage, o.SuppressUsage, o.CAFlag = true, trustlist.UsageClient, !s.strictClientUsage, trustlist.CAFlag(s.clientCAFlag)
	return o
}

// checkClientUsageOptions fails when WithClientCertificateCAFlag or
// WithStrictClientCertificateUsage is given to a server that validates client
// certificates without its trust list.
func (s *serverConfig) checkClientUsageOptions() error {
	if s.clientUsageSet && s.clientCheck == nil && s.push == nil {
		return errors.New("server: WithClientCertificateCAFlag and WithStrictClientCertificateUsage apply to the trust list of the server; a ClientCertificateValidator decides for itself, and WithInsecureAcceptUntrustedClientCertificates validates nothing")
	}
	return nil
}
