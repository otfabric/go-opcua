// SPDX-License-Identifier: MIT

package opcua

import (
	"crypto"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"
	"github.com/otfabric/go-opcua/internal/signercache"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/internal/appcert"
	"github.com/otfabric/go-opcua/internal/trustlist"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uacp"
	"github.com/otfabric/go-opcua/uapolicy"
	"github.com/otfabric/go-opcua/uasc"
)

// serverCertValidator holds options for server certificate validation.
type serverCertValidator struct {
	// untrustedWait bounds a decision of onUntrusted, 0 for
	// DefaultUntrustedCertificateWait.
	untrustedWait        time.Duration
	insecureSkipVerify   bool
	trustedCerts         *x509.CertPool
	trustedCertsList     []*x509.Certificate
	serverApplicationURI string // expected URI SAN from the server's ApplicationDescription
	// provenURI is the ApplicationUri of the server of the first session,
	// when the configuration has none (Client.recordApplication).
	provenURI atomic.Pointer[string]
	hostName  bool // see VerifyServerHostName

	// strictUsage is set by StrictServerCertificateUsage, caFlag by
	// ServerCertificateCAFlag.
	strictUsage bool
	caFlag      CAFlagPolicy

	// trustList is the list of TrustList and Client.SetTrustList, nil
	// without one; trustListOptions are those of TrustListValidation.
	trustList        atomic.Pointer[trustlist.List]
	trustListOptions trustlist.Options
	onUntrusted      UntrustedCertificateHandler

	// now is the clock of the validation against a trust list, nil for
	// the current time.
	now func() time.Time
}

const (
	DefaultDialTimeout = uacp.DefaultDialTimeout
)

// DefaultClientConfig returns the default configuration for a client
// to establish a secure channel.
//
// It names no security policy, which [NewClient] refuses: a client chooses
// its security with [SecurityFromEndpoint], or with [SecurityPolicy] and
// [SecurityMode], or opts out of it with [InsecureNoSecurity].
func DefaultClientConfig() *uasc.Config {
	return &uasc.Config{
		SecurityPolicyURI: ua.SecurityPolicyURINone,
		SecurityMode:      ua.MessageSecurityModeNone,
		Lifetime:          uint32(time.Hour / time.Millisecond),
		RequestTimeout:    10 * time.Second,
		AutoReconnect:     true,
		ReconnectInterval: 5 * time.Second,
	}
}

// DefaultSessionConfig returns the default configuration for a client
// to establish a session.
func DefaultSessionConfig() *uasc.SessionConfig {
	return &uasc.SessionConfig{
		SessionTimeout: 20 * time.Minute,
		ClientDescription: &ua.ApplicationDescription{
			ApplicationURI:  "urn:otfabric:opcua:client",
			ProductURI:      "urn:otfabric:opcua",
			ApplicationName: ua.NewLocalizedText("otfabric/go-opcua - OPC UA implementation in Go"),
			ApplicationType: ua.ApplicationTypeClient,
		},
		LocaleIDs:          []string{"en-us"},
		UserTokenSignature: &ua.SignatureData{},
	}
}

// Config contains all config options.
type Config struct {
	dialer              *uacp.Dialer
	sechan              *uasc.Config
	session             *uasc.SessionConfig
	logger              *callback.Logger
	allowNoSecurity     bool
	stateCh             chan<- ConnState
	stateFunc           func(ConnState)
	recoveryFunc        func(SubscriptionRecoveryEvent)
	metrics             ClientMetrics
	retryPolicy         RetryPolicy
	retryUnknown        bool // RetryUnknownOutcome
	skipNamespaceUpdate bool
	certValidator       serverCertValidator
	// returnDiagnostics is the ReturnDiagnostics mask of every request
	// (ReturnDiagnostics option).
	returnDiagnostics uint32

	// securityObserver and securityQueueSize are those of
	// WithSecurityObserver.
	securityObserver  ClientSecurityObserver
	securityQueueSize int

	// dynamicTypes is set by DynamicTypeDecoding: the client decodes
	// structures it has no Go type for with their DataTypeDefinition.
	dynamicTypes bool

	// reverse is set when the client waits for the server to connect
	// (reverse connect) instead of connecting to it.
	reverse *reverseConfig

	// issuers are the certificates of IssuerCertificates.
	issuers []*x509.Certificate

	// tlsConfig is the TLS configuration of opc.wss and opc.https
	// endpoints, httpClient the HTTP client of opc.https endpoints (nil:
	// one is made from tlsConfig).
	tlsConfig  *tls.Config
	httpClient *http.Client

	// transportProfile is the TransportProfileUri of the endpoint
	// (TransportProfile option, SecurityFromEndpoint); a JSON profile makes
	// an opc.https or opc.wss endpoint use the UA JSON mapping.
	transportProfile string

	// discoveredEndpoint is the endpoint given to SecurityFromEndpoint.
	// CreateSession compares it with the server's endpoints (Part 4
	// §5.7.2).
	discoveredEndpoint *ua.EndpointDescription

	// discoveredEndpoints is the list given to DiscoveredEndpoints, and
	// skipDiscoveredEndpoints is set by InsecureSkipDiscoveredEndpointsCheck.
	discoveredEndpoints     endpointList
	skipDiscoveredEndpoints bool

	// keepAlive is the SessionKeepAlive interval (0: half the revised
	// session timeout), and keepAliveOff is set by SessionKeepAlive(0).
	keepAlive    time.Duration
	keepAliveOff bool

	// serverStateInterval is the MonitorServerState interval, 0 without the
	// option, and serverStateFunc its handler.
	serverStateInterval time.Duration
	serverStateFunc     func(ServerStateEvent)
	// deliveryFunc is the handler of WithDeliveryHandler.
	deliveryFunc func(DeliveryEvent)

	// returnTimeLimit is the limit of WaitForEstimatedReturnTime, 0 without
	// the option.
	returnTimeLimit time.Duration

	// applicationURI is the URI of the ApplicationURI option, and
	// defaultCert the files of WithDefaultCertificate.
	applicationURI string
	defaultCert    *defaultCertificate

	// tokenSource is the source of AuthIssuedTokenSource, nil without one.
	tokenSource *tokenSource

	// maxPublishRequests is the MaxPublishRequests bound, 0 for
	// DefaultMaxPublishRequests.
	maxPublishRequests int
}

func DefaultDialer() *uacp.Dialer {
	// Clone DefaultClientACK so options like ReceiveBufferSize cannot mutate
	// the package-level defaults shared by other clients/tests in-process.
	ack := *uacp.DefaultClientACK
	return &uacp.Dialer{
		Dialer: &net.Dialer{
			Timeout: uacp.DefaultDialTimeout,
		},
		ClientACK: &ack,
	}
}

func newConfig() *Config {
	return &Config{
		dialer:  DefaultDialer(),
		sechan:  DefaultClientConfig(),
		session: DefaultSessionConfig(),
		logger:  silentLogger(),
	}
}

// ApplyConfig applies the config options to the default configuration.
func ApplyConfig(opts ...Option) (*Config, error) {
	cfg := newConfig()

	var errs []error
	for _, opt := range opts {
		if err := opt(cfg); err != nil {
			errs = append(errs, err)
		}
	}
	return cfg, errors.Join(errs...)
}

// Option is an option function type to modify the configuration.
type Option func(*Config) error

// WithRetryPolicy sets the retry policy for failed client requests.
// By default no retries are performed.
//
// A request that changes something at the server is not sent again once the
// server may have carried it out: when the connection was lost, or the request
// timed out, after it was sent, or when the server answered it with a
// ServiceResult that does not refuse it as a whole. The policy is not asked
// then, and the error matches [errors.ErrOutcomeUnknown]. These are Write,
// Call, HistoryUpdate, AddNodes, AddReferences, DeleteNodes, DeleteReferences,
// UnregisterNodes and the services of MonitoredItems, Subscriptions (except
// Republish) and Sessions. They are retried when they certainly were not
// carried out: there was no connection to send them on, or the server refused
// them (Bad_SessionIdInvalid, Bad_TcpServerTooBusy and the like). A request
// that only reads is retried after every failure. [RetryUnknownOutcome]
// retries all requests alike.
//
// Example:
//
//	// Retry up to 4 times with exponential back-off.
//	opcua.WithRetryPolicy(opcua.ExponentialBackoff(200*time.Millisecond, 5*time.Second, 4))
func WithRetryPolicy(p RetryPolicy) Option {
	return func(cfg *Config) error {
		cfg.retryPolicy = p
		return nil
	}
}

// RetryUnknownOutcome makes the policy of [WithRetryPolicy] apply to every
// failed request, also to one that changes something at the server and that the
// server may have carried out already, as before v1.98.0. The default is false.
//
// A Method the server runs may then run twice, and so may a Write, without the
// application getting to know: use it only when every such request of the
// application may be carried out more than once.
func RetryUnknownOutcome(b bool) Option {
	return func(cfg *Config) error {
		cfg.retryUnknown = b
		return nil
	}
}

// WithLogger sets the logger for the client.
// By default logging is disabled (silent discard handler).
// Pass nil to restore the silent default.
func WithLogger(l *slog.Logger) Option {
	return func(cfg *Config) error {
		if l == nil {
			cfg.logger = silentLogger()
			return nil
		}
		cfg.logger = callback.NewLogger(l)
		return nil
	}
}

// ApplicationName sets the application name in the session configuration.
func ApplicationName(s string) Option {
	return func(cfg *Config) error {
		cfg.session.ClientDescription.ApplicationName = ua.NewLocalizedText(s)
		return nil
	}
}

// ApplicationURI sets the application uri in the session configuration.
func ApplicationURI(s string) Option {
	return func(cfg *Config) error {
		cfg.session.ClientDescription.ApplicationURI = s
		cfg.applicationURI = s
		return nil
	}
}

// AutoReconnect sets the auto reconnect state of the secure channel.
func AutoReconnect(b bool) Option {
	return func(cfg *Config) error {
		cfg.sechan.AutoReconnect = b
		return nil
	}
}

// ReconnectInterval is interval duration between each reconnection attempt.
func ReconnectInterval(d time.Duration) Option {
	return func(cfg *Config) error {
		cfg.sechan.ReconnectInterval = d
		return nil
	}
}

// Lifetime sets the lifetime of the secure channel in milliseconds. After 75 %
// of it the client renews the SecurityToken, or on opc.https, which has none,
// validates the server certificate again (Part 4 §6.1.7).
// The RequestedLifetime is a UInt32 (Part 4 §5.6.2.2): a negative duration
// is sent as 0 and one longer than about 49.7 days as the largest value.
func Lifetime(d time.Duration) Option {
	return func(cfg *Config) error {
		cfg.sechan.Lifetime = clampMillis(d)
		return nil
	}
}

// clampMillis returns d in whole milliseconds, limited to the range of a
// UInt32.
func clampMillis(d time.Duration) uint32 {
	switch ms := d / time.Millisecond; {
	case ms < 0:
		return 0
	case ms > math.MaxUint32:
		return math.MaxUint32
	default:
		return uint32(ms)
	}
}

// Locales sets the locales in the session configuration.
func Locales(locale ...string) Option {
	return func(cfg *Config) error {
		cfg.session.LocaleIDs = locale
		return nil
	}
}

// ProductURI sets the product uri in the session configuration.
func ProductURI(s string) Option {
	return func(cfg *Config) error {
		cfg.session.ClientDescription.ProductURI = s
		return nil
	}
}

// stubbed out for testing.
var randomRequestID func() uint32 = nil

// RandomRequestID assigns a random initial request id.
//
// The request id is generated using the 'rand' package and it
// is the caller's responsibility to initialize the random number
// generator properly.
func RandomRequestID() Option {
	return func(cfg *Config) error {
		if randomRequestID != nil {
			cfg.sechan.RequestIDSeed = randomRequestID()
		} else {
			cfg.sechan.RequestIDSeed = uint32(rand.Int31())
		}
		return nil
	}
}

// RemoteCertificate sets the server certificate.
func RemoteCertificate(cert []byte) Option {
	return func(cfg *Config) error {
		cfg.sechan.RemoteCertificate = cert
		return nil
	}
}

// RemoteCertificateFile sets the server certificate from the file
// in PEM or DER encoding.
func RemoteCertificateFile(filename string) Option {
	return func(cfg *Config) error {
		if filename == "" {
			return nil
		}

		cert, err := loadCertificate(filename)
		if err != nil {
			return err
		}
		cfg.sechan.RemoteCertificate = cert
		return nil
	}
}

// SecurityMode sets the security mode for the secure channel.
func SecurityMode(m ua.MessageSecurityMode) Option {
	return func(cfg *Config) error {
		cfg.sechan.SecurityMode = m
		return nil
	}
}

// SecurityModeString sets the security mode for the secure channel.
// Valid values are "None", "Sign", and "SignAndEncrypt".
func SecurityModeString(s string) Option {
	return func(cfg *Config) error {
		cfg.sechan.SecurityMode = ua.MessageSecurityModeFromString(s)
		return nil
	}
}

// SecurityPolicy sets the security policy uri for the secure channel.
func SecurityPolicy(s string) Option {
	return func(cfg *Config) error {
		cfg.sechan.SecurityPolicyURI = ua.FormatSecurityPolicyURI(s)
		return nil
	}
}

// AllowObsoleteSecurityPolicies lets the client use the given obsolete
// security policies: ua.SecurityPolicyURIBasic128Rsa15,
// ua.SecurityPolicyURIBasic256, or their short names. "Obsolete Security
// Policies shall not be enabled / usable without administrative
// intervention" (ConformanceUnit Security Policy Required): without this
// option a client refuses them with errors.ErrObsoleteSecurityPolicy, for
// the SecureChannel and for the user identity token, however they were
// chosen ([SecurityPolicy], [SecurityFromEndpoint], [AuthPolicyID]).
//
// Each policy is allowed on its own. The option only allows: it does not
// change which endpoint [SelectEndpoint] chooses without the name of a
// policy, and the server certificate is validated as with any other policy.
// The client logs at Warn when it uses one. Give it only for servers, such
// as controllers without newer firmware, that offer nothing better.
func AllowObsoleteSecurityPolicies(policies ...string) Option {
	return func(cfg *Config) error {
		for _, p := range policies {
			uri := ua.FormatSecurityPolicyURI(p)
			if !ua.IsObsoleteSecurityPolicy(uri) {
				return fmt.Errorf("%w: AllowObsoleteSecurityPolicies: %q is not an obsolete security policy", errors.ErrInvalidSecurityConfig, p)
			}
			cfg.sechan.ObsoleteSecurityPolicies = append(cfg.sechan.ObsoleteSecurityPolicies, uri)
		}
		return nil
	}
}

// obsoletePolicies returns the obsolete security policies the client is
// configured to use: that of the SecureChannel and that of a user identity
// token with a secret or a signature.
func (cfg *Config) obsoletePolicies() []string {
	policies := []string{cfg.sechan.SecurityPolicyURI}
	switch cfg.session.UserIdentityToken.(type) {
	case nil, *ua.AnonymousIdentityToken:
	default:
		policies = append(policies, cfg.session.AuthPolicyURI)
	}
	policies = slices.DeleteFunc(policies, func(p string) bool { return !ua.IsObsoleteSecurityPolicy(p) })
	return slices.Compact(policies)
}

// checkObsoletePolicies refuses the obsolete security policies that are not
// allowed. The SecureChannel refuses them too; here the error comes before
// there is a connection.
func (cfg *Config) checkObsoletePolicies() error {
	for _, p := range cfg.obsoletePolicies() {
		if !slices.Contains(cfg.sechan.ObsoleteSecurityPolicies, p) {
			return fmt.Errorf("%w: %s", errors.ErrObsoleteSecurityPolicy, p)
		}
	}
	return nil
}

// SkipNamespaceUpdate disables automatic namespace table update on connect
// and reconnect. Use this when the server does not support namespace queries.
// The monitored items of a subscription that is recreated in a new session then
// keep their namespace indexes.
// See https://github.com/otfabric/go-opcua/pull/512 for discussion.
func SkipNamespaceUpdate() Option {
	return func(cfg *Config) error {
		cfg.skipNamespaceUpdate = true
		return nil
	}
}

// SessionName sets the name in the session configuration.
func SessionName(s string) Option {
	return func(cfg *Config) error {
		cfg.session.SessionName = s
		return nil
	}
}

// SessionTimeout sets the timeout in the session configuration.
func SessionTimeout(d time.Duration) Option {
	return func(cfg *Config) error {
		cfg.session.SessionTimeout = d
		return nil
	}
}

// SessionKeepAlive sets how long the session of a connected client may go
// without a request before the client sends one to keep it open: a Read of
// the State Variable of the ServerStatus (i=2259). "Clients shall be
// prepared to submit requests in a timely manner to prevent the Session from
// closing automatically" (Part 4 §5.7.2.1), and without a Subscription "the
// connection can be monitored by periodically reading the State Variable"
// (Part 4 §6.7).
//
// By default the keep-alive is sent after half the revised session timeout
// without a request. A d > 0 sets that time; one at or above the revised
// session timeout is replaced by half of it. SessionKeepAlive(0) turns the
// keep-alive off. A negative d is an error.
//
// Every request of the session counts, Publish requests too, so a client
// that is in use sends no keep-alive. The keep-alive runs while the client
// is Connected, from Connect to Close. A keep-alive that gets no response
// within the RequestTimeout, or that the server answers with
// Bad_SessionClosed, is handled as a lost connection: the client goes to
// Disconnected and, with AutoReconnect, recovers as after a broken
// connection. Any other answer of the server leaves the client as it is:
// the server received the request. The value read is not used.
func SessionKeepAlive(d time.Duration) Option {
	return func(cfg *Config) error {
		if d < 0 {
			return fmt.Errorf("opcua: SessionKeepAlive: negative interval %v", d)
		}
		cfg.keepAlive, cfg.keepAliveOff = d, d == 0
		return nil
	}
}

// DefaultMaxPublishRequests is the default of [MaxPublishRequests].
const DefaultMaxPublishRequests = 10

// MaxPublishRequests sets the largest number of Publish requests the client
// keeps outstanding in its session. The default is
// [DefaultMaxPublishRequests]; n < 1 is an error.
//
// The client supplies "a sufficient number of Publish requests to the Server
// so that Notifications can be sent whenever a publish timer expires" (the
// ConformanceUnit Subscription Client Basic of OPC 10000-7; Subscription
// Client Publish Multiple: "Send multiple Publish Service requests to assure
// that the Server is always able to send Notifications"). It keeps one
// Publish request per Subscription outstanding, and one more for the
// response on its way back ("the Client may wish to pipeline Publish
// requests", OPC 10000-4 §5.14.5.1), but no more than n. A server that
// answers Bad_TooManyPublishRequests gets fewer for the rest of the
// session: "it shall not issue another Publish request before one of its
// outstanding Publish requests is returned from the Server" (§5.14.5.1).
// MaxPublishRequests(1) keeps one Publish request outstanding, whatever the
// number of Subscriptions.
func MaxPublishRequests(n int) Option {
	return func(cfg *Config) error {
		if n < 1 {
			return fmt.Errorf("opcua: MaxPublishRequests: %d is less than 1", n)
		}
		cfg.maxPublishRequests = n
		return nil
	}
}

// publishRequestBound returns the MaxPublishRequests bound.
func (cfg *Config) publishRequestBound() int {
	if cfg.maxPublishRequests == 0 {
		return DefaultMaxPublishRequests
	}
	return cfg.maxPublishRequests
}

// keepAliveInterval returns how long a session with the revised timeout
// revised may be idle before the client sends a keep-alive, 0 for never.
func (cfg *Config) keepAliveInterval(revised time.Duration) time.Duration {
	if cfg.keepAliveOff || revised <= 0 {
		return 0
	}
	if cfg.keepAlive > 0 && cfg.keepAlive < revised {
		return cfg.keepAlive
	}
	return revised / 2
}

// PrivateKey sets the RSA private key in the secure channel configuration.
//
// For the key of an ECC application instance certificate use
// PrivateKeySigner.
func PrivateKey(key *rsa.PrivateKey) Option {
	return func(cfg *Config) error {
		cfg.sechan.LocalKey = key
		cfg.sechan.LocalPrivateKey = nil
		return nil
	}
}

// PrivateKeySigner sets the private key of the client's application instance
// certificate. It accepts every supported key type: an *rsa.PrivateKey for
// the RSA security policies, an ECDSA key (P-256 or P-384) for the ECC
// security policies ECC_nistP256, ECC_nistP384, ECC_nistP256_AesGcm and
// ECC_nistP256_ChaChaPoly, an Ed25519 key for ECC_curve25519, an ECDSA key on
// brainpoolP256r1 or brainpoolP384r1 for ECC_brainpoolP256r1 and
// ECC_brainpoolP384r1, and an Ed448 key (github.com/cloudflare/circl/sign/
// ed448) for ECC_curve448.
//
// An ECC key only has to sign, so it may be any crypto.Signer with an ECDSA,
// Ed25519 or Ed448 public key, for example a key held in an HSM. An RSA key also
// decrypts and must be an *rsa.PrivateKey.
func PrivateKeySigner(key crypto.Signer) Option {
	return func(cfg *Config) error {
		setLocalKey(cfg, key)
		return nil
	}
}

// setLocalKey stores the application instance key. An RSA key goes where it
// always went, so code that reads the RSA field keeps working.
func setLocalKey(cfg *Config, key crypto.Signer) {
	cfg.sechan.LocalKey, cfg.sechan.LocalPrivateKey = nil, nil
	switch k := key.(type) {
	case nil:
	case *rsa.PrivateKey:
		cfg.sechan.LocalKey = k
	default:
		cfg.sechan.LocalPrivateKey = signercache.Wrap(key) // Public read once, here
	}
}

// PrivateKeyFile sets the private key in the secure channel configuration
// from a PEM or DER encoded file. The key is an RSA key (PKCS #1 or PKCS #8)
// an ECDSA key on a NIST or Brainpool curve (PKCS #8 or SEC 1 "EC PRIVATE
// KEY") or an Ed25519 or Ed448 key (PKCS #8).
func PrivateKeyFile(filename string) Option {
	return func(cfg *Config) error {
		if filename == "" {
			return nil
		}
		key, err := loadPrivateKey(filename)
		if err != nil {
			return err
		}
		setLocalKey(cfg, key)
		return nil
	}
}

func loadPrivateKey(filename string) (crypto.Signer, error) {
	b, err := os.ReadFile(filename)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errors.ErrInvalidPrivateKey, err)
	}
	return uapolicy.ParsePrivateKey(b)
}

// Certificate sets the client X509 certificate in the secure channel configuration.
// It also detects and sets the ApplicationURI from the URI within the certificate.
func Certificate(cert []byte) Option {
	return func(cfg *Config) error {
		return setCertificate(cert, cfg)
	}
}

// CertificateFile sets the client X509 certificate in the secure channel configuration
// from the PEM or DER encoded file. It also detects and sets the ApplicationURI
// from the URI within the certificate.
func CertificateFile(filename string) Option {
	return func(cfg *Config) error {
		if filename == "" {
			return nil
		}

		cert, err := loadCertificate(filename)
		if err != nil {
			return err
		}
		return setCertificate(cert, cfg)
	}
}

// IssuerCertificates sends the issuers of the client's application instance
// certificate after it, in OpenSecureChannel and CreateSession: "applications
// have the option of including a partial or complete chain whenever they pass
// a Certificate" (OPC 10000-6 §6.2.6). A server can then validate the
// certificate when its own lists have only one CA of the chain (OPC 10000-4
// §6.1.3).
//
// Each argument is a DER encoded CA certificate, or several, in any order. The
// client sends those of the chain that starts at its certificate; a root CA is
// sent when it is given. OpenSecureChannel carries as many of them as fit its
// chunk (OPC 10000-6 §6.7.2.3). NewClient fails when none of them issued the
// certificate of the client. Without this option, the default, only the
// certificate is sent. "All OPC UA applications shall accept partial or
// complete chains" (§6.2.6), but not all do (docs/interop-gaps.md).
func IssuerCertificates(certs ...[]byte) Option {
	return func(cfg *Config) error {
		issuers, err := appcert.ParseIssuers(certs)
		if err != nil {
			return fmt.Errorf("opcua: IssuerCertificates: %w", err)
		}
		cfg.issuers = append(cfg.issuers, issuers...)
		return nil
	}
}

// applyIssuers puts the certificates of IssuerCertificates after that of the
// client. NewClient calls it after the options.
func (cfg *Config) applyIssuers() error {
	if len(cfg.issuers) == 0 {
		return nil
	}
	leaf := cfg.sechan.Certificate
	chain, err := uapolicy.CertificateChain(leaf, cfg.issuers)
	if err != nil {
		return fmt.Errorf("opcua: IssuerCertificates: the certificate of the client: %w", err)
	}
	if len(chain) == len(leaf) {
		return fmt.Errorf("opcua: IssuerCertificates: %w: none of them issued the certificate of the client", errors.ErrInvalidCertificate)
	}
	cfg.sechan.Certificate = chain
	return nil
}

func loadCertificate(filename string) ([]byte, error) {
	b, err := os.ReadFile(filename)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errors.ErrInvalidCertificate, err)
	}

	// Try PEM decoding regardless of file extension; handles .crt, .pem, etc.
	if block, _ := pem.Decode(b); block != nil {
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("%w: PEM block type %q is not CERTIFICATE", errors.ErrInvalidCertificate, block.Type)
		}
		return block.Bytes, nil
	}

	// No PEM header found; assume DER-encoded.
	return b, nil
}

func setCertificate(cert []byte, cfg *Config) error {
	cfg.sechan.Certificate = cert

	// Extract the application URI from the certificate.
	x509cert, err := uapolicy.ParseCertificate(cert)
	if err != nil {
		return fmt.Errorf("%w: %w", errors.ErrInvalidCertificate, err)
	}
	if len(x509cert.URIs) == 0 {
		return nil
	}
	appURI := x509cert.URIs[0].String()
	if appURI == "" {
		return nil
	}
	cfg.session.ClientDescription.ApplicationURI = appURI
	return nil
}

// selectUserTokenPolicy returns the first UserTokenPolicy of ep with the type
// authType. One with an obsolete security policy, or with one that a secret is
// not sent with on a channel without security (checkTokenPolicy), gives way to
// the first one with another, but not to one without security, which would send
// the secret in the clear. It returns nil when there is none.
func selectUserTokenPolicy(ep *ua.EndpointDescription, authType ua.UserTokenType) *ua.UserTokenPolicy {
	var first *ua.UserTokenPolicy
	for _, t := range ep.UserIdentityTokens {
		if t == nil || t.TokenType != authType {
			continue
		}
		policy := t.SecurityPolicyURI
		if policy == "" {
			policy = ep.SecurityPolicyURI
		}
		switch {
		case !ua.IsObsoleteSecurityPolicy(policy) && !secretOverNone(ep, authType, policy) && (first == nil || policy != ua.SecurityPolicyURINone):
			return t
		case first == nil:
			first = t
		}
	}
	return first
}

// SecurityFromEndpoint sets the server-related security parameters from
// a chosen endpoint (received from GetEndpoints()).
//
// CreateSession compares the endpoint with the one the server returns in
// the CreateSession response, which arrives over the SecureChannel, and
// fails with StatusBadSecurityChecksFailed when they differ in the security
// policy, mode, level, transport profile, application URI or user token
// policies (Part 4 §5.7.2). The endpoint URL is not compared.
//
// When ep is one of the endpoints [GetEndpoints] or [Client.GetEndpoints]
// returned (the same pointer, not a copy), CreateSession also compares the
// whole list ep came in with the endpoints of its response, as for
// [DiscoveredEndpoints]. [InsecureSkipDiscoveredEndpointsCheck] turns that
// comparison off.
func SecurityFromEndpoint(ep *ua.EndpointDescription, authType ua.UserTokenType) Option {
	return func(cfg *Config) error {
		cfg.discoveredEndpoint = ep
		cfg.transportProfile = ep.TransportProfileURI
		cfg.sechan.SecurityPolicyURI = ep.SecurityPolicyURI
		cfg.sechan.SecurityMode = ep.SecurityMode
		cfg.sechan.RemoteCertificate = ep.ServerCertificate
		cfg.sechan.Thumbprint = uapolicy.Thumbprint(ep.ServerCertificate)

		// Store the server's ApplicationURI for certificate binding verification.
		if ep.Server != nil && ep.Server.ApplicationURI != "" {
			cfg.certValidator.serverApplicationURI = ep.Server.ApplicationURI
		}

		if t := selectUserTokenPolicy(ep, authType); t != nil {
			if cfg.session.UserIdentityToken == nil {
				switch authType {
				case ua.UserTokenTypeAnonymous:
					cfg.session.UserIdentityToken = &ua.AnonymousIdentityToken{}
				case ua.UserTokenTypeUserName:
					cfg.session.UserIdentityToken = &ua.UserNameIdentityToken{}
				case ua.UserTokenTypeCertificate:
					cfg.session.UserIdentityToken = &ua.X509IdentityToken{}
				case ua.UserTokenTypeIssuedToken:
					cfg.session.UserIdentityToken = &ua.IssuedIdentityToken{}
				}
			}

			cfg.session.UserIdentityToken.SetPolicyID(t.PolicyID)
			if t.SecurityPolicyURI != "" {
				cfg.session.AuthPolicyURI = t.SecurityPolicyURI
			} else {
				cfg.session.AuthPolicyURI = ep.SecurityPolicyURI
			}
			return nil
		}

		if cfg.session.UserIdentityToken == nil {
			cfg.session.UserIdentityToken = &ua.AnonymousIdentityToken{PolicyID: defaultAnonymousPolicyID}
			cfg.session.AuthPolicyURI = ua.SecurityPolicyURINone
		}
		return nil
	}
}

// DiscoveredEndpoints gives the client the endpoint list it selected its
// endpoint from, the answer of GetEndpoints. That answer comes over a
// channel without security; CreateSession returns the server's endpoints
// again, over the SecureChannel, and the client verifies the one list with
// the other (Part 4 §5.7.2.2, serverEndpoints). When they differ, the client
// closes the session before ActivateSession and Connect fails with an error
// matching ua.StatusBadSecurityChecksFailed.
//
// The lists differ when an endpoint of one has no endpoint in the other with
// the same security policy, security mode, security level, transport
// profile and user token policies (in any order), the same application URI
// when both name their application, and the same server certificate,
// compared as bytes, when both carry one. The order of the lists does not
// matter, nor does the endpoint URL: the client may reach the server under
// another name than the one the server uses.
//
// The client keeps a copy of the compared fields; endpoints that are nil
// are left out. A list without endpoints is an error. The list applies to
// every CreateSession of the client, also when it reconnects; when the
// client fetches the endpoints again after a server certificate change (see
// [AutoReconnect]), it compares with those.
//
// Without this option the client compares the list when the endpoint given
// to [SecurityFromEndpoint] came from [GetEndpoints] (see there). The option
// takes precedence over that list.
func DiscoveredEndpoints(endpoints []*ua.EndpointDescription) Option {
	return func(cfg *Config) error {
		l := newEndpointList(endpoints)
		if l == nil {
			return fmt.Errorf("opcua: DiscoveredEndpoints: no endpoints")
		}
		cfg.discoveredEndpoints = l
		return nil
	}
}

// InsecureSkipDiscoveredEndpointsCheck turns off the comparison of the
// discovered endpoint list with the endpoints of the CreateSession response
// (see [DiscoveredEndpoints]), wherever the list comes from and in whatever
// order the options are given. This is the behaviour of v1.32.1 and earlier.
// The comparison of the endpoint given to [SecurityFromEndpoint] with the
// response stays.
//
// Without the comparison, a client that selects its endpoint from the
// GetEndpoints answer (as [SelectEndpoint] does) cannot tell whether that
// answer, which comes over a channel without security, lists the endpoints
// the server offers.
func InsecureSkipDiscoveredEndpointsCheck() Option {
	return func(cfg *Config) error {
		cfg.skipDiscoveredEndpoints = true
		return nil
	}
}

// AuthPolicyID sets the policy ID of the user identity token.
//
// This can be called before or after an AuthXXX method. If called before,
// the policy ID is stored and applied once the token type is set.
//
// Most callers should use SecurityFromEndpoint which automatically
// determines the correct policy ID from the endpoint description.
func AuthPolicyID(policy string) Option {
	return func(cfg *Config) error {
		if cfg.session.UserIdentityToken == nil {
			// Defer until an AuthXXX method creates the token.
			cfg.session.PendingPolicyID = policy
			return nil
		}
		cfg.session.UserIdentityToken.SetPolicyID(policy)
		return nil
	}
}

// AuthAnonymous sets the authentication mode to anonymous.
//
// The policy ID is typically set via SecurityFromEndpoint.
// It can also be set explicitly with AuthPolicyID (in any order).
func AuthAnonymous() Option {
	return func(cfg *Config) error {
		if cfg.session.UserIdentityToken == nil {
			cfg.session.UserIdentityToken = &ua.AnonymousIdentityToken{}
		}

		_, ok := cfg.session.UserIdentityToken.(*ua.AnonymousIdentityToken)
		if !ok {
			cfg.logger.Warn("non-anonymous authentication already configured, ignoring")
			return nil
		}
		applyPendingPolicyID(cfg)
		return nil
	}
}

// AuthUsername sets the authentication mode to username/password.
//
// The policy ID is typically set via SecurityFromEndpoint.
// It can also be set explicitly with AuthPolicyID (in any order).
func AuthUsername(user, pass string) Option {
	return func(cfg *Config) error {
		if cfg.session.UserIdentityToken == nil {
			cfg.session.UserIdentityToken = &ua.UserNameIdentityToken{}
		}

		t, ok := cfg.session.UserIdentityToken.(*ua.UserNameIdentityToken)
		if !ok {
			cfg.logger.Warn("non-username authentication already configured, ignoring")
			return nil
		}

		t.UserName = user
		cfg.session.AuthPassword = pass
		applyPendingPolicyID(cfg)
		return nil
	}
}

// AuthCertificate sets the authentication mode to X509 certificate.
//
// The policy ID is typically set via SecurityFromEndpoint.
// It can also be set explicitly with AuthPolicyID (in any order).
func AuthCertificate(cert []byte) Option {
	return func(cfg *Config) error {
		if cfg.session.UserIdentityToken == nil {
			cfg.session.UserIdentityToken = &ua.X509IdentityToken{}
		}

		t, ok := cfg.session.UserIdentityToken.(*ua.X509IdentityToken)
		if !ok {
			cfg.logger.Warn("non-certificate authentication already configured, ignoring")
			return nil
		}

		t.CertificateData = cert
		applyPendingPolicyID(cfg)
		return nil
	}
}

// AuthPrivateKey sets the client's authentication RSA private key
// Note: PolicyID still needs to be set outside of this method, typically through
// the SecurityFromEndpoint() Option.
//
// For the key of an ECC user certificate use AuthPrivateKeySigner.
func AuthPrivateKey(key *rsa.PrivateKey) Option {
	return func(cfg *Config) error {
		cfg.sechan.UserKey = key
		cfg.sechan.UserPrivateKey = nil
		return nil
	}
}

// AuthPrivateKeySigner sets the private key of the user certificate given
// with AuthCertificate. It accepts every supported key type: an
// *rsa.PrivateKey, or a crypto.Signer with an ECDSA, Ed25519 or Ed448 public
// key when the user token is protected with an ECC security policy (Ed25519
// for ECC_curve25519, Ed448 for ECC_curve448, ECDSA for the others).
func AuthPrivateKeySigner(key crypto.Signer) Option {
	return func(cfg *Config) error {
		cfg.sechan.UserKey, cfg.sechan.UserPrivateKey = nil, nil
		switch k := key.(type) {
		case nil:
		case *rsa.PrivateKey:
			cfg.sechan.UserKey = k
		default:
			cfg.sechan.UserPrivateKey = key
		}
		return nil
	}
}

// AuthIssuedToken sets the authentication mode to an externally-issued token.
//
// tokenData is the opaque token value whose format depends on the token type
// advertised by the server's UserTokenPolicy (e.g. SAML, JWT, WS-Security).
// See OPC-UA Part 4, §7.40.6 for details on IssuedIdentityToken encoding.
// The client has this one token; for tokens that expire see
// [AuthIssuedTokenSource].
//
// The policy ID is typically set via SecurityFromEndpoint.
// It can also be set explicitly with AuthPolicyID (in any order).
func AuthIssuedToken(tokenData []byte) Option {
	return func(cfg *Config) error {
		t := cfg.issuedIdentityToken()
		if t == nil {
			return nil
		}
		t.TokenData = tokenData
		cfg.tokenSource = nil
		return nil
	}
}

// applyPendingPolicyID applies a deferred policy ID (set by AuthPolicyID
// before any AuthXXX call) to the current user identity token.
func applyPendingPolicyID(cfg *Config) {
	if cfg.session.PendingPolicyID != "" && cfg.session.UserIdentityToken != nil {
		cfg.session.UserIdentityToken.SetPolicyID(cfg.session.PendingPolicyID)
		cfg.session.PendingPolicyID = ""
	}
}

// RequestTimeout sets the timeout for all requests over SecureChannel.
func RequestTimeout(t time.Duration) Option {
	return func(cfg *Config) error {
		cfg.sechan.RequestTimeout = t
		return nil
	}
}

// Dialer sets the uacp.Dialer to establish the connection to the server.
func Dialer(d *uacp.Dialer) Option {
	return func(cfg *Config) error {
		cfg.dialer = d
		return nil
	}
}

// TLSConfig sets the TLS configuration of opc.wss (Part 6 §7.5) and
// opc.https (Part 6 §7.4) endpoints: RootCAs, the roots the server's TLS
// certificate is verified against (nil for the system roots), a client TLS
// certificate for servers that require one, ServerName. The TLS certificates
// are separate from the application instance certificates, which secure the
// session as on opc.tcp. TLS 1.2 is the minimum version. A uacp.Dialer
// given with the Dialer option keeps its own TLSConfig if it has one.
func TLSConfig(c *tls.Config) Option {
	return func(cfg *Config) error {
		cfg.tlsConfig = c
		return nil
	}
}

// HTTPClient sets the HTTP client that posts the requests to an opc.https
// endpoint, for a proxy or transport of the application's own. Without it
// the client uses uasc.NewHTTPSClient with the TLSConfig option. It must not
// time requests out on its own: a Publish request waits on the server.
func HTTPClient(c *http.Client) Option {
	return func(cfg *Config) error {
		cfg.httpClient = c
		return nil
	}
}

// TransportProfile selects the transport mapping of the endpoint by its
// TransportProfileUri (Part 7). The URL scheme selects the transport, and
// by default its UA Binary mapping; ua.TransportProfileHTTPSJSON (an
// opc.https endpoint, Part 6 §7.4.5) and ua.TransportProfileWSSJSON (an
// opc.wss endpoint, Part 6 §7.5.2) select its UA JSON mapping instead,
// where every service message is a JSON message without secure
// conversation. A JSON profile whose scheme is not that of the endpoint
// URL fails Dial with errors.ErrInvalidEndpoint. SecurityFromEndpoint sets
// the profile of the endpoint it is given, so that selecting a wss-uajson
// or https-uajson endpoint with SelectEndpointForTransport is enough.
func TransportProfile(uri string) Option {
	return func(cfg *Config) error {
		cfg.transportProfile = uri
		return nil
	}
}

// ECCSignLegacyKeyLength derives the keys of a SecureChannel in the
// SecurityMode Sign with ECC_nistP256, ECC_nistP384, ECC_brainpoolP256r1 or
// ECC_brainpoolP384r1 as open62541 v1.5.9 and earlier do, for a server that
// derives them that way (see uasc.Config.ECCSignLegacyKeyLength). By default
// the client follows Part 6 §6.8.1 Step 1 and open62541 since v1.5.10.
func ECCSignLegacyKeyLength() Option {
	return func(cfg *Config) error {
		cfg.sechan.ECCSignLegacyKeyLength = true
		return nil
	}
}

// HTTPSJSONContentType sets the Content-Type of the requests over
// https-uajson (TransportProfile ua.TransportProfileHTTPSJSON). The default
// is uasc.HTTPSJSONContentType, application/json (Part 6 §7.4.2);
// uasc.HTTPSJSONContentTypeLegacy, application/opcua+uajson, reaches
// servers that take only that one, such as UA-.NETStandard 2.0.2.
func HTTPSJSONContentType(contentType string) Option {
	return func(cfg *Config) error {
		cfg.sechan.HTTPSJSONContentType = contentType
		return nil
	}
}

// DialTimeout sets the timeout for establishing the UACP connection.
// Defaults to DefaultDialTimeout. Set to zero for no timeout.
func DialTimeout(d time.Duration) Option {
	return func(cfg *Config) error {
		cfg.dialer.Dialer.Timeout = d
		return nil
	}
}

// MaxMessageSize sets the maximum message size for the UACP handshake: the
// largest response body the client accepts (Part 6 §7.1.2.3). The client
// accepts no more than this even if the server announces a larger limit; 0,
// the default, takes the server's limit, or uacp.DefaultMaxMessageSize when
// the server has none.
func MaxMessageSize(n uint32) Option {
	return func(cfg *Config) error {
		cfg.dialer.ClientACK.MaxMessageSize = n
		return nil
	}
}

// MaxChunkCount sets the maximum chunk count for the UACP handshake: the
// most chunks of a response the client accepts (Part 6 §7.1.2.3). As with
// MaxMessageSize, 0 takes the server's limit, or uacp.DefaultMaxChunkCount.
func MaxChunkCount(n uint32) Option {
	return func(cfg *Config) error {
		cfg.dialer.ClientACK.MaxChunkCount = n
		return nil
	}
}

// ReceiveBufferSize sets the receive buffer size for the UACP handshake.
func ReceiveBufferSize(n uint32) Option {
	return func(cfg *Config) error {
		cfg.dialer.ClientACK.ReceiveBufSize = n
		return nil
	}
}

// SendBufferSize sets the send buffer size for the UACP handshake.
func SendBufferSize(n uint32) Option {
	return func(cfg *Config) error {
		cfg.dialer.ClientACK.SendBufSize = n
		return nil
	}
}

// WithConnStateHandler sets a callback for receiving client connection state changes.
//
// The handler runs on a goroutine of the client that runs the handlers of
// the application (this one, the ConnStateChan, the
// SubscriptionRecoveryHandler and the handler of MonitorServerState) in
// order; nothing the client does waits for it (design callback-isolation
// §11.2). It holds 64 events: when it is full, a state change replaces the
// one queued last (the latest state wins) and other events are dropped,
// counted in the expvars StateChangesCoalesced and ObserverEventsDropped.
// Connect and Close wait until the handler saw the state they leave the
// client in, as long as their context allows and at most 10 s. A panic of
// the handler is recovered and logged and changes nothing; a handler that
// ends its goroutine (runtime.Goexit) is logged, and the next event runs on
// a new goroutine.
func WithConnStateHandler(h func(ConnState)) Option {
	return func(cfg *Config) error {
		cfg.stateFunc = h
		return nil
	}
}

// WithConnStateChan sets a channel for receiving client connection state
// changes. The states are sent from the goroutine that runs the handlers of
// the application (see [WithConnStateHandler]): a channel that is not
// received from holds up those handlers, not the client. A send that is
// still waiting when Close returns ends then. Connect and Close wait until
// the channel took the states queued before they return, as long as their
// context allows and at most 10 s: a goroutine that receives from the
// channel and itself calls Connect or Close, with an unbuffered channel,
// waits that long.
func WithConnStateChan(ch chan<- ConnState) Option {
	return func(cfg *Config) error {
		cfg.stateCh = ch
		return nil
	}
}

// WithSubscriptionRecoveryHandler sets a callback that is invoked once per
// subscription after each automatic reconnect recovery attempt.
//
// The handler runs on the goroutine that runs the handlers of the
// application, as for [WithConnStateHandler]; the recovery does not wait
// for it. A panic of the handler is recovered and logged; a handler that
// ends its goroutine (runtime.Goexit) stops nothing. It receives a
// [SubscriptionRecoveryEvent] describing the outcome for each subscription:
// whether it was transferred, republished, recreated, partially recovered,
// or lost due to an unrecoverable gap.
//
// This mirrors the [WithConnStateHandler] pattern and is the recommended way
// to implement observability for subscription recovery without polling.
func WithSubscriptionRecoveryHandler(h func(SubscriptionRecoveryEvent)) Option {
	return func(cfg *Config) error {
		cfg.recoveryFunc = h
		return nil
	}
}

// WithDeliveryHandler sets a handler that is told when the delivery of a
// subscription with [DeliveryBlock] is suspended, active again or failed
// (see [DeliveryState]): the channel of the subscription, which does not
// keep up, cannot carry it. The handler runs on the goroutine that runs the
// handlers of the application, as for [WithConnStateHandler]; nothing waits
// for it, and an event that does not fit in its queue is dropped and
// counted. A panic of the handler is recovered and logged.
func WithDeliveryHandler(h func(DeliveryEvent)) Option {
	return func(cfg *Config) error {
		cfg.deliveryFunc = h
		return nil
	}
}

// WithMetrics sets a metrics callback handler for the client.
// All methods are called synchronously; implementations must be non-blocking.
func WithMetrics(m ClientMetrics) Option {
	return func(cfg *Config) error {
		cfg.metrics = m
		return nil
	}
}

// InsecureSkipVerify disables server certificate validation.
// When set, the client still parses the server certificate to extract the
// public key (required for signing and encryption), but does not verify the
// trust chain, expiration, or application URI.
//
// This is INSECURE and should only be used for development and testing.
func InsecureSkipVerify() Option {
	return func(cfg *Config) error {
		cfg.certValidator.insecureSkipVerify = true
		return nil
	}
}

// InsecureNoSecurity connects without message security: security policy None
// and security mode None. Messages are neither signed nor encrypted and the
// server is not authenticated, so anyone on the network path can read and
// change them, and any password sent is exposed.
//
// A client refuses to run this way unless this option is given
// (errors.ErrInsecureNotAllowed), also when policy None comes from
// [SecurityPolicy], [SecurityMode] or an endpoint given to
// [SecurityFromEndpoint]. Not needed for the discovery services
// [GetEndpoints], [FindServers] and [FindServersOnNetwork], which the
// specification defines without security, or for transports secured by TLS
// (opc.https, opc.wss).
func InsecureNoSecurity() Option {
	return func(cfg *Config) error {
		cfg.sechan.SecurityPolicyURI = ua.SecurityPolicyURINone
		cfg.sechan.SecurityMode = ua.MessageSecurityModeNone
		cfg.allowNoSecurity = true
		return nil
	}
}

// discoveryNoSecurity permits a channel without security for a discovery
// service, without changing the configured security.
func discoveryNoSecurity() Option {
	return func(cfg *Config) error {
		cfg.allowNoSecurity = true
		return nil
	}
}

// checkMessageSecurity refuses a connection without message security unless
// it was asked for. TLS transports secure the connection themselves and use
// security policy None by definition (Part 6 §7.4, §7.5).
func (cfg *Config) checkMessageSecurity(endpoint string) error {
	if cfg.allowNoSecurity || cfg.sechan.SecurityPolicyURI != ua.SecurityPolicyURINone ||
		cfg.sechan.SecurityMode != ua.MessageSecurityModeNone {
		return nil
	}
	for _, scheme := range []string{"opc.https://", "https://", "opc.wss://", "wss://"} {
		if len(endpoint) >= len(scheme) && strings.EqualFold(endpoint[:len(scheme)], scheme) {
			return nil
		}
	}
	return errors.ErrInsecureNotAllowed
}

// TrustedCertificates adds the CA or self-signed certificates a server
// certificate is validated against: the application trust list (Part 4
// §6.1.3). Nothing else is trusted, the system CA pool included, so a client
// using message security needs this option, [TrustList] or
// [InsecureSkipVerify]. No revocation list is checked, see [TrustList].
//
// Use this to trust self-signed server certificates or private CAs without
// disabling all validation via InsecureSkipVerify. Parse certificates with
// Brainpool or Ed448 keys, which crypto/x509 rejects, with
// uapolicy.ParseCertificate.
func TrustedCertificates(certs ...*x509.Certificate) Option {
	return func(cfg *Config) error {
		if cfg.certValidator.trustedCerts == nil {
			cfg.certValidator.trustedCerts = x509.NewCertPool()
		}
		for _, c := range certs {
			cfg.certValidator.trustedCerts.AddCert(c)
			cfg.certValidator.trustedCertsList = append(cfg.certValidator.trustedCertsList, c)
		}
		return nil
	}
}

// validateServerCertificate validates a DER-encoded server certificate
// against the configured trust settings (see checkServerCertificate).
func (cfg *Config) validateServerCertificate(der []byte, securityMode ua.MessageSecurityMode) error {
	_, err := cfg.checkServerCertificate(der, securityMode)
	return err
}

// checkServerCertificate validates a DER-encoded server certificate against
// the configured trust settings, in the order of OPC 10000-4 §6.1.3 Table 100:
//   - Certificate Structure, Build Certificate Chain and Signature: the
//     chain of the certificate and the issuers the server presented to the
//     certificates given to TrustedCertificates or the trust list;
//   - Trust List Check and Validity Period;
//   - URI: the certificate's URI SAN must match the ApplicationURI
//     advertised by the server (when known via SecurityFromEndpoint), and
//     the client knows it by;
//   - Certificate Usage (trustlist, Options.Peer): the application instance
//     certificate of a Server (OPC 10000-6 §6.2.2 Table 50), its cA flag
//     (ServerCertificateCAFlag) and the issuers of the chain;
//   - Find Revocation List and Revocation Check, with a trust list.
//
// It returns the errors that were suppressed, and a warning for a
// certificate with the cA flag TRUE, for a certificate it accepts. For a
// certificate that fails only the trust check it returns an
// *untrustedCertificateError when there is a handler for it.
//
// If insecureSkipVerify is set the function returns nil immediately.
// If securityMode is None, no validation is performed.
func (cfg *Config) checkServerCertificate(der []byte, securityMode ua.MessageSecurityMode) (warnings []error, _ error) {
	if securityMode == ua.MessageSecurityModeNone {
		return nil, nil
	}

	v := &cfg.certValidator
	if v.insecureSkipVerify {
		return nil, nil
	}

	if len(der) == 0 {
		return nil, fmt.Errorf("%w: the server presented no certificate", errors.ErrNoCertificate)
	}

	// The server may present its certificate as a chain of leaf plus
	// intermediate certificates (e.g. Siemens WinCC Unified Runtime). Parse all
	// of them: x509.ParseCertificate rejects trailing data, so a chain must be
	// parsed with ParseCertificates.
	certs, err := trustlist.ParsePeer(der)
	if err != nil {
		return nil, fmt.Errorf("opcua: server certificate validation failed: %w: %w", errors.ErrInvalidCertificate, err)
	}

	// The step URI. The certificate's URI SAN must match the ApplicationURI
	// the server advertised in its ApplicationDescription (OPC 10000-6
	// §6.2.2). Trusting the CA alone does not prove the certificate belongs
	// to the specific OPC UA application we connected to; the URI SAN is the
	// OPC UA identity binding.
	var identityErr error
	o := v.trustListOptions
	o.Peer, o.Usage, o.SuppressUsage, o.CAFlag = true, trustlist.UsageServer, !v.strictUsage, trustlist.CAFlag(v.caFlag)
	o.OnSuppressed = func(err error) { warnings = append(warnings, err) }
	o.Identity = func(leaf *x509.Certificate) error {
		if want := v.applicationURI(); want != "" && !hasURI(leaf, want) {
			identityErr = fmt.Errorf("opcua: server certificate URI SAN %v does not contain the server ApplicationURI %q: %w",
				leaf.URIs, want, ua.StatusBadCertificateURIInvalid)
			return identityErr
		}
		return nil
	}

	// A certificate that is valid but not trusted, which the handler of
	// OnUntrustedCertificate decides about, has to pass the other checks too.
	chainErr := v.verifyChain(certs, o)
	if identityErr != nil {
		return nil, identityErr
	}
	var untrusted *untrustedCertificateError
	if chainErr != nil && !errors.As(chainErr, &untrusted) {
		return nil, chainErr
	}
	if trustlist.HasCAFlag(certs[0]) {
		warnings = append(warnings, fmt.Errorf("accepting a server certificate with the cA flag TRUE for backward interoperability (OPC 10000-6 Table 50), see ServerCertificateCAFlag"))
	}
	return warnings, chainErr
}

// verifyTrusted verifies certs against the certificates of
// TrustedCertificates, without revocation lists, and makes the steps URI and
// Certificate Usage of o with the chains.
func (v *serverCertValidator) verifyTrusted(certs []*x509.Certificate, o trustlist.Options) error {
	// The roots are the trust list only: the system CA pool serves web PKI
	// names, not OPC UA application instance certificates.
	if len(v.trustedCertsList) == 0 {
		return fmt.Errorf("opcua: server certificate validation failed: %w: no trusted certificates configured, see TrustedCertificates and TrustList", errors.ErrInvalidCertificate)
	}
	roots := x509.NewCertPool()
	for _, c := range v.trustedCertsList {
		roots.AddCert(c)
	}

	// Any additional certificates in the blob are intermediates used to build
	// the trust chain up to a trusted root. A chain with Ed448 signatures,
	// which crypto/x509 cannot verify, is verified against the trusted
	// certificates.
	chains, err := uapolicy.VerifyCertificateChains(certs, roots, v.trustedCertsList)
	if err != nil {
		return fmt.Errorf("opcua: server certificate validation failed: %w", err)
	}
	if err := o.Identity(certs[0]); err != nil {
		return err
	}
	if err := trustlist.CheckChains(chains, o); err != nil {
		return fmt.Errorf("opcua: server certificate validation failed: %w: %w", errors.ErrInvalidCertificate, err)
	}
	return nil
}

// hasURI reports whether uri is a URI of the subjectAltName of c.
func hasURI(c *x509.Certificate, uri string) bool {
	return slices.ContainsFunc(c.URIs, func(u *url.URL) bool { return u.String() == uri })
}
