// SPDX-License-Identifier: MIT

package server

import (
	"crypto"
	"crypto/rsa"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"
	"github.com/otfabric/go-opcua/internal/signercache"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/internal/appcert"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
	"github.com/otfabric/go-opcua/uasc"
)

// Option is an option function type to modify the configuration.
type Option func(*serverConfig) error

// PrivateKey sets the RSA private key in the secure channel configuration.
//
// Together with Certificate it configures the server's RSA application
// instance certificate. Certificates of other key types, for the ECC security
// policies, are added with ApplicationIdentity.
func PrivateKey(key *rsa.PrivateKey) Option {
	return func(s *serverConfig) error {
		s.privateKey = key
		return nil
	}
}

// ApplicationIdentity adds an application instance certificate and its
// private key to the server. It may be given several times, once per key
// type, and combined with Certificate and PrivateKey:
//
//   - an RSA certificate serves the RSA security policies (Basic256Sha256,
//     Aes128_Sha256_RsaOaep, Aes256_Sha256_RsaPss, ...),
//   - an ECDSA P-256 certificate serves ECC_nistP256, ECC_nistP256_AesGcm
//     and ECC_nistP256_ChaChaPoly,
//   - an ECDSA P-384 certificate serves ECC_nistP384 and the three
//     ECC_nistP256 policies,
//   - an Ed25519 certificate serves ECC_curve25519,
//   - an ECDSA brainpoolP256r1 certificate serves ECC_brainpoolP256r1, a
//     brainpoolP384r1 one ECC_brainpoolP384r1 and ECC_brainpoolP256r1,
//   - an Ed448 certificate serves ECC_curve448.
//
// A server that offers RSA and ECC endpoints therefore has (at least) two
// certificates. For every SecureChannel the server uses the first configured
// certificate whose key fits the security policy the client selected, and
// each endpoint advertises the certificate of its policy. All certificates of
// a server should carry the same ApplicationURI.
//
// cert is the DER encoded certificate. An ECC key only has to sign, so it may
// be any crypto.Signer with an ECDSA, Ed25519 or Ed448 public key (for
// example a key held in an HSM); an RSA key must be an *rsa.PrivateKey.
// Certificates with Brainpool and Ed448 keys are parsed with
// uapolicy.ParseCertificate.
func ApplicationIdentity(cert []byte, key crypto.Signer) Option {
	key = signercache.Wrap(key) // Public read once, here
	return func(s *serverConfig) error {
		x509cert, err := uapolicy.ParseCertificate(cert)
		if err != nil {
			return fmt.Errorf("server: failed to parse x509 certificate: %w", err)
		}
		if !uapolicy.KeyMatchesCertificate(key, cert) {
			return fmt.Errorf("server: private key does not belong to the certificate %q", x509cert.Subject.String())
		}
		s.identities = append(s.identities, applicationIdentity{certificate: cert, key: key})

		// The first certificate of a server without a Certificate option is
		// also the one used where no security policy selects one: on
		// unsecured channels.
		if s.certificate == nil {
			s.certificate = cert
			if len(x509cert.URIs) > 0 {
				s.applicationURI = x509cert.URIs[0].String()
			}
			if rsaKey, ok := key.(*rsa.PrivateKey); ok && s.privateKey == nil {
				s.privateKey = rsaKey
			}
		}
		return nil
	}
}

// IssuerCertificates sends the issuers of an application instance certificate
// of the server after it, in GetEndpoints, OpenSecureChannel and CreateSession:
// "applications have the option of including a partial or complete chain
// whenever they pass a Certificate. This includes GetEndpoints, SecureChannel
// negotiation and during the CreateSession / ActivateSession handshake" (OPC
// 10000-6 §6.2.6). A client can then validate the certificate when its own
// lists have only one CA of the chain (OPC 10000-4 §6.1.3).
//
// Each argument is a DER encoded CA certificate, or several, in any order. For
// each of its certificates the server sends those of the chain that starts at
// it; a root CA is sent when it is given. OpenSecureChannel carries as many of
// them as fit its chunk (OPC 10000-6 §6.7.2.3). With [WithPushManagement] the
// CA certificates of the trust list of the DefaultApplicationGroup are looked
// at after certs, which may be empty: the issuers of a certificate that
// UpdateCertificate brings "are already required to be in the associated
// TrustList" (OPC 10000-12 §7.10.5).
//
// Without this option, the default, only the certificate is sent. "All OPC UA
// applications shall accept partial or complete chains" (OPC 10000-6 §6.2.6),
// but not all do (docs/interop-gaps.md).
func IssuerCertificates(certs ...[]byte) Option {
	return func(s *serverConfig) error {
		issuers, err := appcert.ParseIssuers(certs)
		if err != nil {
			return fmt.Errorf("server: IssuerCertificates: %w", err)
		}
		s.sendIssuers = true
		s.issuers = append(s.issuers, issuers...)
		return nil
	}
}

// withIssuers returns cert, an application instance certificate of the server,
// as it is sent: followed by its issuers with IssuerCertificates.
func (s *serverConfig) withIssuers(cert []byte) []byte {
	if !s.sendIssuers {
		return cert
	}
	issuers := s.issuers
	if s.trustIssuers != nil {
		issuers = slices.Concat(issuers, s.trustIssuers())
	}
	chain, err := uapolicy.CertificateChain(cert, issuers)
	if err != nil {
		return cert // none
	}
	return chain
}

// applicationIdentity is an application instance certificate with its key.
type applicationIdentity struct {
	certificate []byte
	key         crypto.Signer
}

// identityFor returns the application instance certificate and private key
// the server uses with the security policy.
func (s *serverConfig) identityFor(policyURI string) ([]byte, crypto.Signer, bool) {
	s.idMu.RLock()
	defer s.idMu.RUnlock()
	// The Certificate / PrivateKey pair comes first: it is what a server
	// without ApplicationIdentity has, and it must keep behaving as before.
	var primary crypto.Signer
	if s.privateKey != nil {
		primary = s.privateKey
	}
	if policyURI == ua.SecurityPolicyURINone {
		return s.certificate, primary, true
	}
	if s.certificate != nil && primary != nil && uapolicy.CheckCertificate(policyURI, s.certificate) == nil {
		return s.certificate, primary, true
	}
	for _, id := range s.identities {
		if uapolicy.CheckCertificate(policyURI, id.certificate) == nil {
			return id.certificate, id.key, true
		}
	}
	return nil, nil, false
}

// canSecure reports whether the server has an application instance
// certificate with its key: the Certificate / PrivateKey pair or one added
// with ApplicationIdentity (which is all a server with ECC certificates only
// has).
func (s *serverConfig) canSecure() bool {
	s.idMu.RLock()
	defer s.idMu.RUnlock()
	return (len(s.certificate) > 0 && s.privateKey != nil) || len(s.identities) > 0
}

// primaryIdentity returns the certificate and RSA key a channel starts with,
// before its security policy selects one (see localIdentity).
func (s *serverConfig) primaryIdentity() ([]byte, *rsa.PrivateKey) {
	s.idMu.RLock()
	defer s.idMu.RUnlock()
	return s.certificate, s.privateKey
}

// certificateFor returns the certificate an endpoint with the security policy
// advertises, as it is sent.
func (s *serverConfig) certificateFor(policyURI string) []byte {
	if cert, _, ok := s.identityFor(policyURI); ok {
		return s.withIssuers(cert)
	}
	return s.withIssuers(s.certificate)
}

// securityEnabled reports whether the security policy is enabled with mode.
func (s *serverConfig) securityEnabled(policy string, mode ua.MessageSecurityMode) bool {
	return slices.Contains(s.enabledSec, security{secPolicy: policy, secMode: mode})
}

// localIdentity selects the certificate and key for a new SecureChannel. It
// is the place where a client that asks for a security policy this server
// does not offer is turned away, before a SecurityToken is issued.
func (s *serverConfig) localIdentity(policyURI string) ([]byte, crypto.Signer, error) {
	if len(s.enabledSec) > 0 {
		enabled := false
		for _, sec := range s.enabledSec {
			if sec.secPolicy == policyURI {
				enabled = true
				break
			}
		}
		if !enabled {
			return nil, nil, fmt.Errorf("server: security policy %q is not enabled", policyURI)
		}
	}
	cert, key, ok := s.identityFor(policyURI)
	if !ok {
		return nil, nil, fmt.Errorf("server: no application instance certificate for security policy %q", policyURI)
	}
	return s.withIssuers(cert), key, nil
}

// EndPoint adds an advertised endpoint to the server based on the host name
// and port.  The first EndPoint registered is also used as the TCP bind
// address unless ListenOn is called explicitly.
//
// host is a host name or an IP address. An IPv6 literal is bracketed in the
// endpoint URL ("::1" gives opc.tcp://[::1]:4840) and may be given with or
// without the brackets; a zone ("fe80::1%eth0") is written as %25 in the URL
// (RFC 6874) and the server binds to that zone.
func EndPoint(host string, port int) Option {
	return func(s *serverConfig) error {
		if s.endpoints == nil {
			s.endpoints = make([]string, 0)
		}
		s.endpoints = append(s.endpoints, endpointURL("opc.tcp", host, port))
		return nil
	}
}

// endpointURL returns the URL scheme://host:port with an IPv6 literal host
// bracketed and its zone escaped (RFC 3986 §3.2.2, RFC 6874). A host that is
// already bracketed is accepted as is.
func endpointURL(scheme, host string, port int) string {
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if strings.Contains(host, ":") {
		// The zone of an IPv6 literal is separated by "%", which is
		// written "%25" in a URL; an escaped zone is kept as it is.
		if i := strings.IndexByte(host, '%'); i >= 0 && !strings.HasPrefix(host[i:], "%25") {
			host = host[:i] + "%25" + host[i+1:]
		}
	}
	return scheme + "://" + net.JoinHostPort(host, strconv.Itoa(port))
}

// ListenOn sets the TCP address the server binds to (e.g. "0.0.0.0:4840").
// Use this when you want the server to accept connections on all interfaces
// without advertising "0.0.0.0" as a reachable endpoint URL.  If not set,
// the server listens on the first EndPoint address.
func ListenOn(addr string) Option {
	return func(s *serverConfig) error {
		s.listenAddr = "opc.tcp://" + addr
		return nil
	}
}

// Certificate sets the client X509 certificate in the secure channel configuration
// and also detects and sets the ApplicationURI from the URI within the certificate.
func Certificate(cert []byte) Option {
	return func(s *serverConfig) error {
		s.certificate = cert

		x509cert, err := uapolicy.ParseCertificate(cert)
		if err != nil {
			return fmt.Errorf("server: failed to parse x509 certificate: %w", err)
		}

		if len(x509cert.URIs) > 0 && !s.applicationURISet {
			s.applicationURI = x509cert.URIs[0].String()
		}
		return nil
	}
}

// ApplicationURI sets the ApplicationUri of the server: the globally unique
// name it reports in its endpoint descriptions and announces as ServerUri
// when it opens a reverse connection (see [WithReverseConnect]).
//
// A server with a certificate does not need this option: the ApplicationUri
// is taken from the certificate (see [Certificate]), with which it must be
// identical anyway. Use it for a server without a certificate, which has no
// ApplicationUri otherwise.
func ApplicationURI(uri string) Option {
	return func(s *serverConfig) error {
		if uri == "" {
			return fmt.Errorf("server: empty ApplicationURI")
		}
		s.applicationURI = uri
		s.applicationURISet = true
		return nil
	}
}

// InsecureNoSecurity offers endpoints without message security: security
// policy None and security mode None. Messages are neither signed nor
// encrypted and clients are not authenticated by a certificate.
//
// [Server.Start] refuses a server that offers None without this option,
// and a server with no security configured at all
// (errors.ErrInsecureNotAllowed). A secure-only server still answers the
// discovery services, which the specification defines without security.
func InsecureNoSecurity() Option {
	return func(s *serverConfig) error {
		s.allowNoSecurity = true
		for _, sec := range s.enabledSec {
			if sec.secPolicy == ua.SecurityPolicyURINone {
				return nil // already enabled: the option is idempotent
			}
		}
		return EnableSecurity(ua.SecurityPolicyURINone, ua.MessageSecurityModeNone)(s)
	}
}

// checkMessageSecurity refuses to offer security policy None unless it was
// asked for, and refuses a server without any security configured.
func (s *serverConfig) checkMessageSecurity() error {
	if s.allowNoSecurity {
		return nil
	}
	if len(s.enabledSec) == 0 {
		return fmt.Errorf("%w: no security configured, see EnableSecurity", errors.ErrInsecureNotAllowed)
	}
	for _, sec := range s.enabledSec {
		if sec.secPolicy == ua.SecurityPolicyURINone {
			return fmt.Errorf("%w: EnableSecurity offers policy None", errors.ErrInsecureNotAllowed)
		}
	}
	return nil
}

// EnableSecurity registers a new endpoint security mode to the server.
// This will also register the security policy against each enabled auth mode.
// Policy None also needs [InsecureNoSecurity].
func EnableSecurity(secPolicy string, secMode ua.MessageSecurityMode) Option {
	return func(s *serverConfig) error {
		if !strings.HasPrefix(secPolicy, "http://opcfoundation.org/UA/SecurityPolicy#") {
			secPolicy = "http://opcfoundation.org/UA/SecurityPolicy#" + secPolicy
		}

		var ok bool
		ss := uapolicy.SupportedPolicies()
		for _, sp := range ss {
			if sp == secPolicy {
				ok = true
				break
			}
		}
		if !ok {
			return fmt.Errorf("server: unsupported security policy %q", secPolicy)
		}

		for _, sec := range s.enabledSec {
			if sec.secPolicy == secPolicy && sec.secMode == secMode {
				return fmt.Errorf("server: security policy %q with mode %v already exists", secPolicy, secMode)
			}
		}

		sec := security{
			secPolicy: secPolicy,
			secMode:   secMode,
		}

		s.enabledSec = append(s.enabledSec, sec)
		return nil
	}
}

// UsernameValidator is a function that validates a username and password.
// Return nil to accept, or an error (typically ua.StatusBadUserAccessDenied)
// to reject the credentials.
type UsernameValidator func(username, password string) error

// WithUsernameValidator registers a username/password validator called during
// ActivateSession when the client presents a UserNameIdentityToken.
// EnableAuthMode(ua.UserTokenTypeUserName) must also be called.
//
// If no validator is registered the server rejects all username tokens with
// Bad_UserAccessDenied: credentials nobody checks are not accepted. Compare
// passwords in constant time (crypto/subtle) or against a password hash.
func WithUsernameValidator(v UsernameValidator) Option {
	return func(s *serverConfig) error {
		s.usernameValidator = v
		return nil
	}
}

// X509UserValidator validates an X.509 identity token presented by a client
// during ActivateSession. The certificate is provided as DER-encoded bytes.
//
// The server already verifies that the client holds the corresponding private
// key (via the UserTokenSignature). This callback is responsible for trust
// decisions: checking the certificate against a configured trust store,
// verifying revocation status, or applying application-specific policy.
//
// Return nil to accept the certificate, or an error to reject it.
// ua.StatusBadIdentityTokenRejected and ua.StatusBadUserAccessDenied are
// the appropriate status codes for policy-based rejection.
type X509UserValidator func(certDER []byte) error

// WithX509UserValidator registers a certificate validator called during
// ActivateSession when the client presents an X509IdentityToken.
// EnableAuthMode(ua.UserTokenTypeCertificate) must also be called.
//
// If no validator is registered the server rejects all X.509 user tokens
// (the server still advertises the token type when the auth mode is enabled,
// but tokens cannot be activated without a configured validator).
func WithX509UserValidator(v X509UserValidator) Option {
	return func(s *serverConfig) error {
		s.x509UserValidator = v
		return nil
	}
}

// IssuedTokenValidator validates an IssuedIdentityToken (a JWT, a Kerberos
// ticket or another token from an authorization service) presented by a
// client during ActivateSession. TokenData holds the token as the issuer
// created it: the server has already decrypted it where the security policy
// encrypts it.
//
// Return nil to accept the token, or an error to reject it
// (ua.StatusBadIdentityTokenRejected or ua.StatusBadUserAccessDenied).
type IssuedTokenValidator func(tok *ua.IssuedIdentityToken) error

// WithIssuedTokenValidator registers the validator called during
// ActivateSession when the client presents an IssuedIdentityToken.
// EnableAuthMode(ua.UserTokenTypeIssuedToken) must also be called.
//
// If no validator is registered the server rejects all issued tokens, as it
// does X.509 user tokens without an X509UserValidator.
func WithIssuedTokenValidator(v IssuedTokenValidator) Option {
	return func(s *serverConfig) error {
		s.issuedTokenValidator = v
		return nil
	}
}

// IssuedTokenTypeJWT is the IssuedTokenType of a UserTokenPolicy for JSON
// Web Tokens (Part 6 §6.5.2.2, Table 54).
const IssuedTokenTypeJWT = "http://opcfoundation.org/UA/UserToken#JWT"

// WithIssuedTokenPolicy sets what the IssuedToken UserTokenPolicy of every
// endpoint advertises (EnableAuthMode(ua.UserTokenTypeIssuedToken)): the
// IssuedTokenType, a URI naming the kind of token the server accepts
// ([IssuedTokenTypeJWT], or a URI of the vendor of the Authorization
// Service), and the IssuerEndpointUrl, whose content depends on the
// Authorization Service and the token type: for a JWT the JSON object of
// Part 6 §6.5.2.2 (Part 4 §7.41). A client uses them to choose the
// Authorization Service it gets the token from.
//
// The validator of [WithIssuedTokenValidator] decides which tokens are
// accepted; this option only announces them. Without it, or with empty
// strings, both fields are empty, as before v1.42.0.
func WithIssuedTokenPolicy(issuedTokenType, issuerEndpointURL string) Option {
	return func(s *serverConfig) error {
		s.issuedTokenType = issuedTokenType
		s.issuerEndpointURL = issuerEndpointURL
		return nil
	}
}

// ClientCertificateValidator validates the application certificate presented
// by a connecting client during OpenSecureChannel (and again at CreateSession
// as defense-in-depth). The certificate is provided as DER-encoded bytes.
//
// It is called for the renewals of the SecurityToken as well
// ("ApplicationInstanceCertificates verification shall be executed every time
// the SecurityToken is renewed for a SecureChannel", OPC 10000-4 §6.1.7): a
// certificate it accepted before but no longer accepts ends the connection.
// It may be called concurrently for different channels.
//
// Return nil to accept the client, or a ua.StatusCode error to reject it.
// ua.StatusBadCertificateUntrusted is the appropriate code when the certificate
// is not in the server's configured trust store. The audit events, the
// [SessionObserver] and the log have the code; the client is told
// Bad_SecurityChecksFailed instead of those for which OPC 10000-4 §6.1.3 Table
// 100 demands it, Bad_CertificateUntrusted among them.
//
// A validator is a delegated decision: it replaces the validation against the
// trust list of the server, so it has to make the checks of Table 100 itself
// (the chain to a trusted certificate, validity, key usage, revocation). The
// server makes the checks that do not depend on trust whatever it answers:
// the signature of OpenSecureChannel that proves the possession of the key,
// the certificate of the SecureChannel and of CreateSession being the same,
// and the ApplicationUri of the certificate (Part 4 §5.7.2). A certificate it
// accepts is that of a trusted application (the Role TrustedApplication, OPC
// 10000-3 §4.9.2).
//
// When no validator, trust list or push management is configured, the server
// validates against an empty trust list: it trusts no application certificate
// until one is given with [Server.SetClientTrustList]. Before v1.50.0 it
// accepted every application certificate then; see
// [WithInsecureAcceptUntrustedClientCertificates].
type ClientCertificateValidator func(certDER []byte) error

// WithClientCertificateTrustList is [WithClientTrustList] with trusted
// certificates only: a client whose application certificate is neither one of
// them nor issued by one is rejected at OpenSecureChannel, also when the
// SecurityToken is renewed and the certificate, a CA or a revocation list has
// expired since (CreateSession retains the same check as defense-in-depth).
//
// Each caCertDER is a DER-encoded X.509 CA certificate or a trusted
// application instance certificate. A self-signed one needs nothing else. The
// clients of a CA, and a CA-issued certificate that is listed itself, need the
// current revocation list of the CA, which this option has no place for (OPC
// 10000-4 §6.1.3 Table 100, Find Revocation List): use [WithClientTrustList],
// give the server the lists with [Server.SetClientTrustList] before it starts,
// or accept their absence with [WithTrustListValidation].
//
// Brainpool and Ed448 keys are supported; see uapolicy.VerifyCertificate.
// Passing an empty list configures a server that rejects all client certificates.
func WithClientCertificateTrustList(caCertDER ...[]byte) Option {
	return func(s *serverConfig) error {
		if sc := s.setClientTrust(&ua.TrustListDataType{TrustedCertificates: caCertDER}); sc != ua.StatusOK {
			return fmt.Errorf("WithClientCertificateTrustList: %w", sc)
		}
		return nil
	}
}

// WithClientCertificateValidator sets the validator of the application
// certificates of connecting clients (see [ClientCertificateValidator]): the
// application decides which clients it trusts, e.g. from a trust list it
// keeps and changes while the server runs, and records the certificates it
// refuses for an administrator to review (Part 12 §7.8.2.2 calls them the
// rejected list). A trust list that changes applies to open channels when
// their SecurityToken is renewed, and to the sessions of opc.https, which have
// none, at that rate and when they are activated again (Part 4 §6.1.7). The
// certificate the validator gets is the one the client sent, which may be
// followed by its issuers (Part 6 §6.7.2).
//
// It replaces the trust list of [WithClientTrustList] and
// [WithClientCertificateTrustList] (the option given last applies) and cannot be combined with [WithPushManagement], which
// validates against its own trust list.
func WithClientCertificateValidator(v ClientCertificateValidator) Option {
	return func(s *serverConfig) error {
		s.clientCertificateValidator, s.clientCheck, s.clientTrust = v, nil, nil
		return nil
	}
}

// WithInsecureAcceptUntrustedClientCertificates makes the server accept the
// application certificate of every client, as servers without a trust list or
// validator did before v1.50.0. It is not secure: "applications shall never
// communicate with another application that they do not trust" (OPC 10000-4
// §6.1.3). Use it only where the users are authenticated and the network
// restricts who connects, until the trust list is configured
// ([WithClientTrustList], [WithClientCertificateTrustList], [WithPushManagement]).
//
// It restores only the decision of trust. The server still verifies the
// signature that proves the possession of the key of the certificate, that the
// SecureChannel and CreateSession have the same certificate and that it is for
// the ApplicationUri of the client (Part 4 §5.7.2), and SecurityPolicy None
// stays as it is. A certificate accepted this way is not trusted: its sessions
// do not get the Role TrustedApplication (OPC 10000-3 §4.9.2), whatever the
// [RoleMapper] returns. [Server.SetClientTrustList] has no trust list to
// replace.
//
// [Server.Start] logs a warning. New fails when the option is combined with a
// trust list, a [ClientCertificateValidator] or [WithPushManagement].
func WithInsecureAcceptUntrustedClientCertificates() Option {
	return func(s *serverConfig) error {
		s.acceptUntrustedClients = true
		return nil
	}
}

// applyClientTrustDefault gives a server without a validation of client
// certificates of its own an empty trust list, which trusts nothing (OPC
// 10000-4 §6.1.3), unless [WithInsecureAcceptUntrustedClientCertificates]
// asked for the earlier behaviour.
func (s *serverConfig) applyClientTrustDefault() error {
	if s.acceptUntrustedClients {
		if s.clientCertificateValidator != nil || s.push != nil {
			return fmt.Errorf("server: WithInsecureAcceptUntrustedClientCertificates cannot be combined with a trust list, WithClientCertificateValidator or WithPushManagement")
		}
		return nil
	}
	if s.clientCertificateValidator == nil && s.push == nil {
		_ = s.setClientTrust(&ua.TrustListDataType{}) // an empty list always parses
	}
	return nil
}

// warnUntrustedClients logs that the server accepts the application
// certificates of all clients.
func (s *serverConfig) warnUntrustedClients() {
	if s.acceptUntrustedClients {
		s.logger.Warn("server: the application certificates of all clients are accepted without a trust list; configure WithClientTrustList, WithClientCertificateTrustList or WithPushManagement",
			"option", "WithInsecureAcceptUntrustedClientCertificates")
	}
}

// ECCSignLegacyKeyLength derives the keys of SecureChannels in the
// SecurityMode Sign with ECC_nistP256, ECC_nistP384, ECC_brainpoolP256r1 or
// ECC_brainpoolP384r1 as open62541 v1.5.9 and earlier do: L covers the
// signing key, the encrypting key and the IV. By default the server follows
// Part 6 §6.8.1 Step 1, where L covers the signing key alone, as open62541
// does since v1.5.10. The two give different signing keys, so a client using
// the other derivation cannot use such a channel; SignAndEncrypt and the
// other policies are not affected. It applies to the channels the server
// accepts and to its registration with a discovery server.
func ECCSignLegacyKeyLength() Option {
	return func(s *serverConfig) error {
		s.eccSignLegacyKeyLength = true
		return nil
	}
}

// AllowUsernameOnNone permits the server to advertise UserName token policies
// on None/None (unencrypted) endpoints, where the password is sent in clear
// text: "This configuration should not be used unless the network traffic is
// encrypted in some other manner such as a VPN" (Part 4 §7.40.4).  By default,
// non-anonymous tokens are only advertised on encrypted endpoints.
func AllowUsernameOnNone() Option {
	return func(s *serverConfig) error {
		s.allowUsernameOnNone = true
		return nil
	}
}

// AllowInvalidUserTokenPadding accepts a password in the legacy format (Part 4
// §7.40.2.2) that is followed by padding which is not all zeros: "Servers shall
// reject UserIdentityTokens with invalid padding. Administrators shall be able
// to configure Servers to accept UserIdentityTokens with invalid padding." Use
// it only for a client that cannot do better.
func AllowInvalidUserTokenPadding() Option {
	return func(s *serverConfig) error {
		s.invalidTokenPadding = true
		return nil
	}
}

// EnableAuthMode registers a new user authentication mode to the server.
// All AuthModes except Anonymous require encryption by default, so EnableSecurity()
// must also be called with at least one non-"None" SecurityPolicy.
//
// The UserName, Certificate and IssuedToken modes also need their validator
// (WithUsernameValidator, WithX509UserValidator, WithIssuedTokenValidator):
// without it the server advertises the token type but rejects every token
// of that type, and New logs a warning.
func EnableAuthMode(tokenType ua.UserTokenType) Option {
	return func(s *serverConfig) error {
		for _, a := range s.enabledAuth {
			if a.tokenType == tokenType {
				return fmt.Errorf("server: auth mode %v already registered", tokenType)
			}
		}

		a := authMode{
			tokenType: tokenType,
		}

		s.enabledAuth = append(s.enabledAuth, a)
		return nil
	}
}

// WithResponseWriteTimeout sets how long the server waits for a response to
// be written to a client before it gives up on that client.
//
// Every secure channel has its own response writer, so a client that stops
// reading its responses does not hold up the others. Once a response to such
// a client has been waiting for d, the client is considered stalled and its
// connection is closed; its session and subscriptions then end through their
// own timeouts unless the client reconnects. Other channels are not
// affected.
//
// The default is 15 seconds. Choose a larger value, up to 60 seconds, for
// clients on very slow links that fetch large responses; a larger one is an
// error, as the time a peer that is gone holds its connection is bounded.
// Zero or a negative value selects the default.
func WithResponseWriteTimeout(d time.Duration) Option {
	return func(s *serverConfig) error {
		if d > maxResponseWriteTimeout {
			return fmt.Errorf("server: WithResponseWriteTimeout: %v, want at most %v", d, maxResponseWriteTimeout)
		}
		s.responseWriteTimeout = d
		return nil
	}
}

// maxResponseWriteTimeout is the largest WithResponseWriteTimeout.
const maxResponseWriteTimeout = 60 * time.Second

// WithMaxPendingResponses sets how many requests of one secure channel may
// be in flight, that is received but not yet answered on the wire, at a
// time.
//
// When a client has n requests in flight the server stops reading further
// requests from that client until responses have been written. This bounds
// the memory one client can occupy with queued responses and applies TCP
// back pressure to a client that sends requests faster than it reads the
// answers; it never drops a request. Publish requests that are waiting for
// a notification do not count.
//
// The clients of opc.https and of opcua+uajson share one SecureChannel each
// per SecurityPolicy (Part 6 §7.4.1). There the bound is that of each Session,
// and of the requests without a Session of each network address; the channel
// has 16 times as many.
//
// The default is 256. Zero or a negative value selects the default.
func WithMaxPendingResponses(n int) Option {
	return func(s *serverConfig) error {
		s.maxPendingResponses = n
		return nil
	}
}

func defaultChannelConfig() *uasc.Config {
	return &uasc.Config{
		SecurityPolicyURI: ua.SecurityPolicyURINone,
		SecurityMode:      ua.MessageSecurityModeNone,
		Lifetime:          uint32(time.Hour / time.Millisecond),
	}
}

func ServerName(name string) Option {
	return func(s *serverConfig) error {
		s.applicationName = name
		return nil
	}
}

func ManufacturerName(name string) Option {
	return func(s *serverConfig) error {
		s.manufacturerName = name
		return nil
	}
}

func ProductName(name string) Option {
	return func(s *serverConfig) error {
		s.productName = name
		return nil
	}
}

func SoftwareVersion(name string) Option {
	return func(s *serverConfig) error {
		s.softwareVersion = name
		return nil
	}
}

// SetLogger sets the logger for the server.
// By default logging is disabled (silent discard handler).
// Pass nil to restore the silent default.
func SetLogger(l *slog.Logger) Option {
	return func(s *serverConfig) error {
		if l == nil {
			s.logger = silentLogger()
			return nil
		}
		s.logger = callback.NewLogger(l)
		return nil
	}
}

// WithSlogLogger sets the logger from an slog.Logger.
// Pass nil to restore the silent default.
func WithSlogLogger(l *slog.Logger) Option {
	return func(s *serverConfig) error {
		if l == nil {
			s.logger = silentLogger()
			return nil
		}
		s.logger = callback.NewLogger(l)
		return nil
	}
}

// warnUnvalidatedAuthModes logs the enabled authentication modes that have no
// validator: the server rejects every token of such a mode.
func (s *serverConfig) warnUnvalidatedAuthModes() {
	for _, a := range s.enabledAuth {
		var missing string
		switch {
		case a.tokenType == ua.UserTokenTypeUserName && s.usernameValidator == nil:
			missing = "WithUsernameValidator"
		case a.tokenType == ua.UserTokenTypeCertificate && s.x509UserValidator == nil:
			missing = "WithX509UserValidator"
		case a.tokenType == ua.UserTokenTypeIssuedToken && s.issuedTokenValidator == nil:
			missing = "WithIssuedTokenValidator"
		default:
			continue
		}
		s.logger.Warn("server: auth mode enabled without a validator; every token of this type is rejected",
			"token_type", a.tokenType.String(), "option", missing)
	}
}
