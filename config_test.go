// SPDX-License-Identifier: MIT

package opcua

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	goerrors "github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uacp"
	"github.com/otfabric/go-opcua/uapolicy"
	"github.com/otfabric/go-opcua/uasc"
	"github.com/stretchr/testify/require"
)

// test certificate generated with
// go run ~/sdk/gotip/src/crypto/tls/generate_cert.go -rsa-bits 1024 -host localhost
// expires Jun  5 20:10:13 2020 GMT.
var (
	certPEM = []byte(`-----BEGIN CERTIFICATE-----
MIIB9TCCAV6gAwIBAgIRAJkygYaTfLZ9tOwtJvxdP7EwDQYJKoZIhvcNAQELBQAw
EjEQMA4GA1UEChMHQWNtZSBDbzAeFw0xOTA2MDYyMDEwMTNaFw0yMDA2MDUyMDEw
MTNaMBIxEDAOBgNVBAoTB0FjbWUgQ28wgZ8wDQYJKoZIhvcNAQEBBQADgY0AMIGJ
AoGBAJ8cfel4q4jcXrmGxiXmPrJzg0aZxKdWlPE23fr9KwpYkrQZ5ykzs6sGuuXE
OYtqINQNBP/5VXCinnDOZppI4QHlbUrWfKoGgJU2wQZuAQ7+Pz4l96EM5DnIBArb
liSp5s2LZiVLgw6v9tS6yu/Ci5QyfuyMz4JLg25Vt1KHFCD9AgMBAAGjSzBJMA4G
A1UdDwEB/wQEAwIFoDATBgNVHSUEDDAKBggrBgEFBQcDATAMBgNVHRMBAf8EAjAA
MBQGA1UdEQQNMAuCCWxvY2FsaG9zdDANBgkqhkiG9w0BAQsFAAOBgQAPuVO5vkF9
LfQ1JCrXC52CdKm8Gs+bYaDLQa6re4HaNPHAuEJaeMAHJ/4PHSsg6ghZ1MmBj1pc
GY1Q+sfu64IRjFdhnbL97a6GL+MgEVIvT9cl/DDcXtNZIl28Xk4KwAp3/lB1XrgK
cdqKnNkOBU19ulD8SOKzAPch5ydHPFfXCw==
-----END CERTIFICATE-----
`)

	keyPEM = []byte(`-----BEGIN RSA PRIVATE KEY-----
MIICXQIBAAKBgQCfHH3peKuI3F65hsYl5j6yc4NGmcSnVpTxNt36/SsKWJK0Gecp
M7OrBrrlxDmLaiDUDQT/+VVwop5wzmaaSOEB5W1K1nyqBoCVNsEGbgEO/j8+Jfeh
DOQ5yAQK25YkqebNi2YlS4MOr/bUusrvwouUMn7sjM+CS4NuVbdShxQg/QIDAQAB
AoGAfDdmJUtLv4ErgnOxZg0mjXKY3hlV6b4ycU6AZl4Xp/AWN/yw9v2iGrcaWh6j
PjAQiPvRF3W0Okb6ot7AQ1r6LaGWoRRlAhapJ0ZYw/TrlXULgXuvDjmlU6yfiSQQ
VBBdqJkqDr5El6a85MZlprxYz1OPudZyUGIPcr/wwj+a7pECQQDFVDS5G54T+x/m
RHUkGV+M2osHHBBaRKmiKlblg2U0Ep2P2eYmldcnt5xQxxrQedxkDJAuwR7hTQH0
o/Nnqh9fAkEAzmtUtCJ4Yp+6IBKFffGj86PfGHNSh9DARZ3fQPBDVFtRT9qVCwMA
rU9vJ/n1jvtYCYhzCFCuSSFTEIBglPiJIwJAQSdvjRsgU8qcGsTJxNSX5wMV2pAa
miOHuyKttHRxCwOGgMPaqSzacKPAei9znBhQe7xmMvnS/2MU3TjxGm5ikwJBALXl
YNvnsDwAUsymZZoJEJfHJPXv0Z869eOi7bPUxRAV9D4w+LueZr9SSzpoCtp3ZCnq
YqvGJP7ubbsR1YoQxQ8CQQCyCrltDYji5+KdxMOsDt0v7bCQWkQ3+pik09faK51Y
4upIBnmHPbJ80DfFIj/93JXna5JQpnIZGn/hitRixBWU
-----END RSA PRIVATE KEY-----
`)

	certDER = derBytes(certPEM)
	keyDER  = derBytes(keyPEM)
	cert    = x509Cert(certPEM, keyPEM)

	endpoints = []*ua.EndpointDescription{
		// anonymous auth
		{
			SecurityPolicyURI: "a", // random value for testing
			SecurityMode:      5,   // random value for testing
			ServerCertificate: certDER,
			UserIdentityTokens: []*ua.UserTokenPolicy{
				{
					TokenType:         ua.UserTokenTypeAnonymous,
					SecurityPolicyURI: "b", // random value for testing
				},
			},
		},
		// username auth
		{
			SecurityPolicyURI: "a", // random value for testing
			SecurityMode:      5,   // random value for testing
			ServerCertificate: certDER,
			UserIdentityTokens: []*ua.UserTokenPolicy{
				{
					TokenType:         ua.UserTokenTypeUserName,
					SecurityPolicyURI: "b", // random value for testing
				},
			},
		},
		// x509 cert auth
		{
			SecurityPolicyURI: "a", // random value for testing
			SecurityMode:      5,   // random value for testing
			ServerCertificate: certDER,
			UserIdentityTokens: []*ua.UserTokenPolicy{
				{
					TokenType:         ua.UserTokenTypeCertificate,
					SecurityPolicyURI: "b", // random value for testing
				},
			},
		},
		// issued token auth
		{
			SecurityPolicyURI: "a", // random value for testing
			SecurityMode:      5,   // random value for testing
			ServerCertificate: certDER,
			UserIdentityTokens: []*ua.UserTokenPolicy{
				{
					TokenType:         ua.UserTokenTypeIssuedToken,
					SecurityPolicyURI: "b", // random value for testing
				},
			},
		},
		// no user security policy uri
		{
			SecurityPolicyURI: "c", // random value for testing
			SecurityMode:      5,   // random value for testing
			ServerCertificate: certDER,
			UserIdentityTokens: []*ua.UserTokenPolicy{
				{
					TokenType:         ua.UserTokenTypeIssuedToken,
					SecurityPolicyURI: "", // empty
				},
			},
		},
	}
)

func derBytes(b []byte) []byte {
	block, _ := pem.Decode(b)
	return block.Bytes
}

func x509Cert(c, k []byte) tls.Certificate {
	cert, err := tls.X509KeyPair(c, k)
	if err != nil {
		panic(err)
	}
	return cert
}

func TestOptions(t *testing.T) {
	randomRequestID = func() uint32 { return 125 }
	defer func() { randomRequestID = nil }()

	d := t.TempDir()

	var (
		certDERFile = filepath.Join(d, "cert.der")
		certPEMFile = filepath.Join(d, "cert.pem")
		keyDERFile  = filepath.Join(d, "key.der")
		keyPEMFile  = filepath.Join(d, "key.pem")
	)

	// the error message for "file not found" is platform dependent.
	notFoundError := func(msg, name string) error {
		switch runtime.GOOS {
		case "windows":
			return fmt.Errorf("opcua: invalid %s: open %s: The system cannot find the file specified.", msg, name)
		default:
			return fmt.Errorf("opcua: invalid %s: open %s: no such file or directory", msg, name)
		}
	}

	err := os.WriteFile(certDERFile, certDER, 0644)
	require.NoError(t, err, "WriteFile(certDERFile) failed")

	err = os.WriteFile(certPEMFile, certPEM, 0644)
	require.NoError(t, err, "WriteFile(certPEMFile) failed")

	err = os.WriteFile(keyDERFile, keyDER, 0644)
	require.NoError(t, err, "WriteFile(keyDERFile) failed")

	err = os.WriteFile(keyPEMFile, keyPEM, 0644)
	require.NoError(t, err, "WriteFile(keyPEMFile) failed")
	defer func() { _ = os.Remove(keyPEMFile) }()

	connStateCh := make(chan ConnState)
	connStateFunc := func(ConnState) {}

	tests := []struct {
		name string
		opt  Option
		cfg  *Config
		err  error
	}{
		{
			name: `ApplicationName("a")`,
			opt:  ApplicationName("a"),
			cfg: &Config{
				session: func() *uasc.SessionConfig {
					sc := DefaultSessionConfig()
					sc.ClientDescription.ApplicationName = ua.NewLocalizedText("a")
					return sc
				}(),
			},
		},
		{
			name: `ApplicationURI("a")`,
			opt:  ApplicationURI("a"),
			cfg: &Config{
				session: func() *uasc.SessionConfig {
					sc := DefaultSessionConfig()
					sc.ClientDescription.ApplicationURI = "a"
					return sc
				}(),
				applicationURI: "a",
			},
		},
		{
			name: `AuthAnonymous()`,
			opt:  AuthAnonymous(),
			cfg: &Config{
				session: func() *uasc.SessionConfig {
					sc := DefaultSessionConfig()
					sc.UserIdentityToken = &ua.AnonymousIdentityToken{}
					return sc
				}(),
			},
		},
		{
			name: `AuthCertificate()`,
			opt:  AuthCertificate(certDER),
			cfg: &Config{
				session: func() *uasc.SessionConfig {
					sc := DefaultSessionConfig()
					sc.UserIdentityToken = &ua.X509IdentityToken{
						CertificateData: certDER,
					}
					return sc
				}(),
			},
		},
		{
			name: `AuthPrivateKey()`,
			opt:  AuthPrivateKey(cert.PrivateKey.(*rsa.PrivateKey)),
			cfg: &Config{
				sechan: func() *uasc.Config {
					c := DefaultClientConfig()
					c.UserKey = cert.PrivateKey.(*rsa.PrivateKey)
					return c
				}(),
			},
		},
		{
			name: `AuthIssuedToken()`,
			opt:  AuthIssuedToken([]byte("a")),
			cfg: &Config{
				session: func() *uasc.SessionConfig {
					sc := DefaultSessionConfig()
					sc.UserIdentityToken = &ua.IssuedIdentityToken{
						TokenData: []byte("a"),
					}
					return sc
				}(),
			},
		},
		{
			name: `AuthUsername()`,
			opt:  AuthUsername("user", "pass"),
			cfg: &Config{
				session: func() *uasc.SessionConfig {
					sc := DefaultSessionConfig()
					sc.UserIdentityToken = &ua.UserNameIdentityToken{
						UserName: "user",
					}
					sc.AuthPassword = "pass"
					return sc
				}(),
			},
		},
		{
			name: `AutoReconnect()`,
			opt:  AutoReconnect(true),
			cfg: &Config{
				sechan: func() *uasc.Config {
					c := DefaultClientConfig()
					c.AutoReconnect = true
					return c
				}(),
			},
		},
		{
			name: `ECCSignLegacyKeyLength()`,
			opt:  ECCSignLegacyKeyLength(),
			cfg: &Config{
				sechan: func() *uasc.Config {
					c := DefaultClientConfig()
					c.ECCSignLegacyKeyLength = true
					return c
				}(),
			},
		},
		{
			name: `Certificate`,
			opt:  Certificate(certDER),
			cfg: &Config{
				sechan: func() *uasc.Config {
					c := DefaultClientConfig()
					c.Certificate = certDER
					// todo(fs): test with cert that has a URI
					// sc.ClientDescription.ApplicationURI = ...
					return c
				}(),
			},
		},
		{
			name: `CertificateFile("cert.der")`,
			opt:  CertificateFile(certDERFile),
			cfg: &Config{
				sechan: func() *uasc.Config {
					c := DefaultClientConfig()
					c.Certificate = certDER
					// todo(fs): test with cert that has a URI
					// sc.ClientDescription.ApplicationURI = ...
					return c
				}(),
			},
		},
		{
			name: `CertificateFile("cert.pem")`,
			opt:  CertificateFile(certPEMFile),
			cfg: &Config{
				sechan: func() *uasc.Config {
					c := DefaultClientConfig()
					c.Certificate = certDER
					// todo(fs): test with cert that has a URI
					// sc.ClientDescription.ApplicationURI = ...
					return c
				}(),
			},
		},
		{
			name: `CertificateFile() error`,
			opt:  CertificateFile("x"),
			cfg:  &Config{},
			err:  notFoundError("certificate", "x"),
		},
		{
			name: `WithConnStateChan`,
			opt:  WithConnStateChan(connStateCh),
			cfg: &Config{
				stateCh: connStateCh,
			},
		},
		{
			name: `WithConnStateHandler`,
			opt:  WithConnStateHandler(connStateFunc),
			cfg: &Config{
				stateFunc: connStateFunc,
			},
		},
		{
			name: `WithLogger`,
			opt:  WithLogger(slog.Default()),
			cfg:  &Config{},
		},
		{
			name: `Lifetime(10ms)`,
			opt:  Lifetime(10 * time.Millisecond),
			cfg: &Config{
				sechan: func() *uasc.Config {
					c := DefaultClientConfig()
					c.Lifetime = 10
					return c
				}(),
			},
		},
		{
			name: `Locales("en-us", "de-de")`,
			opt:  Locales("en-us", "de-de"),
			cfg: &Config{
				session: func() *uasc.SessionConfig {
					sc := DefaultSessionConfig()
					sc.LocaleIDs = []string{"en-us", "de-de"}
					return sc
				}(),
			},
		},
		{
			name: `PrivateKey()`,
			opt:  PrivateKey(cert.PrivateKey.(*rsa.PrivateKey)),
			cfg: &Config{
				sechan: func() *uasc.Config {
					c := DefaultClientConfig()
					c.LocalKey = cert.PrivateKey.(*rsa.PrivateKey)
					return c
				}(),
			},
		},
		{
			name: `PrivateKeyFile("key.der")`,
			opt:  PrivateKeyFile(keyDERFile),
			cfg: &Config{
				sechan: func() *uasc.Config {
					c := DefaultClientConfig()
					c.LocalKey = cert.PrivateKey.(*rsa.PrivateKey)
					return c
				}(),
			},
		},
		{
			name: `PrivateKeyFile("key.pem")`,
			opt:  PrivateKeyFile(keyPEMFile),
			cfg: &Config{
				sechan: func() *uasc.Config {
					c := DefaultClientConfig()
					c.LocalKey = cert.PrivateKey.(*rsa.PrivateKey)
					return c
				}(),
			},
		},
		{
			name: `PrivateKeyFile() error`,
			opt:  PrivateKeyFile("x"),
			cfg:  &Config{},
			err:  notFoundError("private key", "x"),
		},
		{
			name: `ProductURI("a")`,
			opt:  ProductURI("a"),
			cfg: &Config{
				session: func() *uasc.SessionConfig {
					sc := DefaultSessionConfig()
					sc.ClientDescription.ProductURI = "a"
					return sc
				}(),
			},
		},
		{
			name: `RandomRequestID()`,
			opt:  RandomRequestID(),
			cfg: &Config{
				sechan: func() *uasc.Config {
					c := DefaultClientConfig()
					c.RequestIDSeed = 125
					return c
				}(),
			},
		},
		{
			name: `ReconnectInterval()`,
			opt:  ReconnectInterval(5 * time.Second),
			cfg: &Config{
				sechan: func() *uasc.Config {
					c := DefaultClientConfig()
					c.ReconnectInterval = 5 * time.Second
					return c
				}(),
			},
		},
		{
			name: `RemoteCertificate`,
			opt:  RemoteCertificate(certDER),
			cfg: &Config{
				sechan: func() *uasc.Config {
					c := DefaultClientConfig()
					c.RemoteCertificate = certDER
					return c
				}(),
			},
		},
		{
			name: `RemoteCertificateFile("cert.der")`,
			opt:  RemoteCertificateFile(certDERFile),
			cfg: &Config{
				sechan: func() *uasc.Config {
					c := DefaultClientConfig()
					c.RemoteCertificate = certDER
					return c
				}(),
			},
		},
		{
			name: `RemoteCertificateFile("cert.pem")`,
			opt:  RemoteCertificateFile(certPEMFile),
			cfg: &Config{
				sechan: func() *uasc.Config {
					c := DefaultClientConfig()
					c.RemoteCertificate = certDER
					return c
				}(),
			},
		},
		{
			name: `RemoteCertificateFile() error`,
			opt:  RemoteCertificateFile("x"),
			cfg:  &Config{},
			err:  notFoundError("certificate", "x"),
		},
		{
			name: `RequestTimeout(5s)`,
			opt:  RequestTimeout(5 * time.Second),
			cfg: &Config{
				sechan: func() *uasc.Config {
					c := DefaultClientConfig()
					c.RequestTimeout = 5 * time.Second
					return c
				}(),
			},
		},
		{
			name: `SecurityFromEndpoint(no-match)`,
			opt: SecurityFromEndpoint(&ua.EndpointDescription{
				SecurityPolicyURI: "a",
				SecurityMode:      5,
				ServerCertificate: certDER,
			}, 0),
			cfg: &Config{
				sechan: func() *uasc.Config {
					c := DefaultClientConfig()
					c.SecurityPolicyURI = "a"
					c.SecurityMode = 5
					c.RemoteCertificate = certDER
					c.Thumbprint = uapolicy.Thumbprint(certDER)
					return c
				}(),
				session: func() *uasc.SessionConfig {
					sc := DefaultSessionConfig()
					sc.UserIdentityToken = &ua.AnonymousIdentityToken{
						PolicyID: defaultAnonymousPolicyID,
					}
					sc.AuthPolicyURI = ua.SecurityPolicyURINone
					return sc
				}(),
			},
		},
		{
			name: `SecurityFromEndpoint(anonymous)`,
			opt:  SecurityFromEndpoint(endpoints[0], ua.UserTokenTypeAnonymous),
			cfg: &Config{
				sechan: func() *uasc.Config {
					c := DefaultClientConfig()
					c.SecurityPolicyURI = "a"
					c.SecurityMode = 5
					c.RemoteCertificate = certDER
					c.Thumbprint = uapolicy.Thumbprint(certDER)
					return c
				}(),
				session: func() *uasc.SessionConfig {
					sc := DefaultSessionConfig()
					sc.UserIdentityToken = &ua.AnonymousIdentityToken{}
					sc.AuthPolicyURI = "b"
					return sc
				}(),
			},
		},
		{
			name: `SecurityFromEndpoint(username)`,
			opt:  SecurityFromEndpoint(endpoints[1], ua.UserTokenTypeUserName),
			cfg: &Config{
				sechan: func() *uasc.Config {
					c := DefaultClientConfig()
					c.SecurityPolicyURI = "a"
					c.SecurityMode = 5
					c.RemoteCertificate = certDER
					c.Thumbprint = uapolicy.Thumbprint(certDER)
					return c
				}(),
				session: func() *uasc.SessionConfig {
					sc := DefaultSessionConfig()
					sc.UserIdentityToken = &ua.UserNameIdentityToken{}
					sc.AuthPolicyURI = "b"
					return sc
				}(),
			},
		},
		{
			name: `SecurityFromEndpoint(certificate)`,
			opt:  SecurityFromEndpoint(endpoints[2], ua.UserTokenTypeCertificate),
			cfg: &Config{
				sechan: func() *uasc.Config {
					c := DefaultClientConfig()
					c.SecurityPolicyURI = "a"
					c.SecurityMode = 5
					c.RemoteCertificate = certDER
					c.Thumbprint = uapolicy.Thumbprint(certDER)
					return c
				}(),
				session: func() *uasc.SessionConfig {
					sc := DefaultSessionConfig()
					sc.UserIdentityToken = &ua.X509IdentityToken{}
					sc.AuthPolicyURI = "b"
					return sc
				}(),
			},
		},
		{
			name: `SecurityFromEndpoint(token)`,
			opt:  SecurityFromEndpoint(endpoints[3], ua.UserTokenTypeIssuedToken),
			cfg: &Config{
				sechan: func() *uasc.Config {
					c := DefaultClientConfig()
					c.SecurityPolicyURI = "a"
					c.SecurityMode = 5
					c.RemoteCertificate = certDER
					c.Thumbprint = uapolicy.Thumbprint(certDER)
					return c
				}(),
				session: func() *uasc.SessionConfig {
					sc := DefaultSessionConfig()
					sc.UserIdentityToken = &ua.IssuedIdentityToken{}
					sc.AuthPolicyURI = "b"
					return sc
				}(),
			},
		},
		{
			name: `SecurityFromEndpoint(no-user-auth-policy-uri)`,
			opt:  SecurityFromEndpoint(endpoints[4], ua.UserTokenTypeIssuedToken),
			cfg: &Config{
				sechan: func() *uasc.Config {
					c := DefaultClientConfig()
					c.SecurityPolicyURI = "c"
					c.SecurityMode = 5
					c.RemoteCertificate = certDER
					c.Thumbprint = uapolicy.Thumbprint(certDER)
					return c
				}(),
				session: func() *uasc.SessionConfig {
					sc := DefaultSessionConfig()
					sc.UserIdentityToken = &ua.IssuedIdentityToken{}
					sc.AuthPolicyURI = "c"
					return sc
				}(),
			},
		},
		{
			name: `SecurityPolicy("None")`,
			opt:  SecurityPolicy("None"),
			cfg: &Config{
				sechan: func() *uasc.Config {
					c := DefaultClientConfig()
					c.SecurityPolicyURI = ua.SecurityPolicyURINone
					return c
				}(),
			},
		},
		{
			name: `SecurityMode(Sign)`,
			opt:  SecurityMode(ua.MessageSecurityModeSign),
			cfg: &Config{
				sechan: func() *uasc.Config {
					c := DefaultClientConfig()
					c.SecurityMode = ua.MessageSecurityModeSign
					return c
				}(),
			},
		},
		{
			name: `SecurityModeString("bad")`,
			opt:  SecurityModeString("bad"),
			cfg: &Config{
				sechan: func() *uasc.Config {
					c := DefaultClientConfig()
					c.SecurityMode = ua.MessageSecurityModeInvalid
					return c
				}(),
			},
		},
		{
			name: `SecurityModeString("None")`,
			opt:  SecurityModeString("None"),
			cfg: &Config{
				sechan: func() *uasc.Config {
					c := DefaultClientConfig()
					c.SecurityMode = ua.MessageSecurityModeNone
					return c
				}(),
			},
		},
		{
			name: `SecurityModeString("Sign")`,
			opt:  SecurityModeString("Sign"),
			cfg: &Config{
				sechan: func() *uasc.Config {
					c := DefaultClientConfig()
					c.SecurityMode = ua.MessageSecurityModeSign
					return c
				}(),
			},
		},
		{
			name: `SecurityModeString("SignAndEncrypt")`,
			opt:  SecurityModeString("SignAndEncrypt"),
			cfg: &Config{
				sechan: func() *uasc.Config {
					c := DefaultClientConfig()
					c.SecurityMode = ua.MessageSecurityModeSignAndEncrypt
					return c
				}(),
			},
		},
		{
			name: `SecurityPolicy("Basic128Rsa15")`,
			opt:  SecurityPolicy("Basic128Rsa15"),
			cfg: &Config{
				sechan: func() *uasc.Config {
					c := DefaultClientConfig()
					c.SecurityPolicyURI = ua.SecurityPolicyURIBasic128Rsa15
					return c
				}(),
			},
		},
		{
			name: `SecurityPolicy("Basic256")`,
			opt:  SecurityPolicy("Basic256"),
			cfg: &Config{
				sechan: func() *uasc.Config {
					c := DefaultClientConfig()
					c.SecurityPolicyURI = ua.SecurityPolicyURIBasic256
					return c
				}(),
			},
		},
		{
			name: `SecurityPolicy("Basic256Sha256")`,
			opt:  SecurityPolicy("Basic256Sha256"),
			cfg: &Config{
				sechan: func() *uasc.Config {
					c := DefaultClientConfig()
					c.SecurityPolicyURI = ua.SecurityPolicyURIBasic256Sha256
					return c
				}(),
			},
		},
		{
			name: `SecurityPolicy("Aes128_Sha256_RsaOaep")`,
			opt:  SecurityPolicy("Aes128_Sha256_RsaOaep"),
			cfg: &Config{
				sechan: func() *uasc.Config {
					c := DefaultClientConfig()
					c.SecurityPolicyURI = ua.SecurityPolicyURIAes128Sha256RsaOaep
					return c
				}(),
			},
		},
		{
			name: `SecurityPolicy("Aes256_Sha256_RsaPss")`,
			opt:  SecurityPolicy("Aes256_Sha256_RsaPss"),
			cfg: &Config{
				sechan: func() *uasc.Config {
					c := DefaultClientConfig()
					c.SecurityPolicyURI = ua.SecurityPolicyURIAes256Sha256RsaPss
					return c
				}(),
			},
		},
		{
			name: `SessionName()`,
			opt:  SessionName("a"),
			cfg: &Config{
				session: func() *uasc.SessionConfig {
					sc := DefaultSessionConfig()
					sc.SessionName = "a"
					return sc
				}(),
			},
		},
		{
			name: `SessionTimeout(5s)`,
			opt:  SessionTimeout(5 * time.Second),
			cfg: &Config{
				session: func() *uasc.SessionConfig {
					sc := DefaultSessionConfig()
					sc.SessionTimeout = 5 * time.Second
					return sc
				}(),
			},
		},
		{
			name: `Dialer()`,
			opt: Dialer(&uacp.Dialer{
				Dialer: &net.Dialer{Timeout: 3 * time.Second},
				ClientACK: &uacp.Acknowledge{
					MaxMessageSize: 1,
					MaxChunkCount:  2,
					SendBufSize:    3,
					ReceiveBufSize: 4,
				},
			}),
			cfg: &Config{
				dialer: &uacp.Dialer{
					Dialer: &net.Dialer{Timeout: 3 * time.Second},
					ClientACK: &uacp.Acknowledge{
						MaxMessageSize: 1,
						MaxChunkCount:  2,
						SendBufSize:    3,
						ReceiveBufSize: 4,
					},
				},
			},
		},
		{
			name: `DialTimeout(5s)`,
			opt:  DialTimeout(5 * time.Second),
			cfg: &Config{
				dialer: func() *uacp.Dialer {
					d := DefaultDialer()
					d.Dialer.Timeout = 5 * time.Second
					return d
				}(),
			},
		},
		{
			name: `MaxMessageSize()`,
			opt:  MaxMessageSize(5),
			cfg: &Config{
				dialer: func() *uacp.Dialer {
					d := DefaultDialer()
					d.ClientACK.MaxMessageSize = 5
					return d
				}(),
			},
		},
		{
			name: `MaxChunkCount()`,
			opt:  MaxChunkCount(5),
			cfg: &Config{
				dialer: func() *uacp.Dialer {
					d := DefaultDialer()
					d.ClientACK.MaxChunkCount = 5
					return d
				}(),
			},
		},
		{
			name: `ReceiveBufferSize()`,
			opt:  ReceiveBufferSize(5),
			cfg: &Config{
				dialer: func() *uacp.Dialer {
					d := DefaultDialer()
					d.ClientACK.ReceiveBufSize = 5
					return d
				}(),
			},
		},
		{
			name: `SendBufferSize()`,
			opt:  SendBufferSize(5),
			cfg: &Config{
				dialer: func() *uacp.Dialer {
					d := DefaultDialer()
					d.ClientACK.SendBufSize = 5
					return d
				}(),
			},
		},
		{
			name: `InsecureSkipVerify()`,
			opt:  InsecureSkipVerify(),
			cfg: &Config{
				certValidator: serverCertValidator{
					insecureSkipVerify: true,
				},
			},
		},
		{
			name: `TrustedCertificates()`,
			opt: func() Option {
				x, _ := x509.ParseCertificate(certDER)
				return TrustedCertificates(x)
			}(),
			cfg: &Config{
				certValidator: serverCertValidator{
					insecureSkipVerify: false,
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.cfg.dialer == nil {
				tt.cfg.dialer = DefaultDialer()
			}
			if tt.cfg.sechan == nil {
				tt.cfg.sechan = DefaultClientConfig()
			}
			if tt.cfg.session == nil {
				tt.cfg.session = DefaultSessionConfig()
			}

			errstr := func(err error) string {
				if err != nil {
					return err.Error()
				}
				return ""
			}

			cfg, err := ApplyConfig(tt.opt)
			if got, want := errstr(err), errstr(tt.err); got != "" || want != "" {
				require.Equal(t, want, got, "got error %q want %q", got, want)
				return
			}
			if tt.cfg.stateFunc != nil { // Functions are not comparable, so we check manually and unset
				require.NotNil(t, cfg.stateFunc)
				tt.cfg.stateFunc = nil
				cfg.stateFunc = nil
			} else {
				require.Nil(t, cfg.stateFunc)
			}
			// A logger is not compared: the default discards (nil).
			if !strings.HasPrefix(tt.name, "WithLogger") {
				require.Nil(t, cfg.logger)
			}
			cfg.logger = nil

			// certValidator contains *x509.CertPool and []*x509.Certificate which
			// have unexported fields and don't compare via DeepEqual. Verify key
			// properties manually and zero out for comparison.
			require.Equal(t, tt.cfg.certValidator.insecureSkipVerify, cfg.certValidator.insecureSkipVerify)
			if tt.cfg.certValidator.trustedCerts != nil || tt.cfg.certValidator.trustedCertsList != nil {
				require.NotNil(t, cfg.certValidator.trustedCerts)
				require.NotNil(t, cfg.certValidator.trustedCertsList)
			} else if cfg.certValidator.trustedCerts != nil {
				// TrustedCertificates was called — verify pool is populated
				require.NotNil(t, cfg.certValidator.trustedCertsList)
			}
			cfg.certValidator = serverCertValidator{}
			tt.cfg.certValidator = serverCertValidator{}

			// SecurityFromEndpoint keeps the endpoint for CreateSession.
			if strings.HasPrefix(tt.name, "SecurityFromEndpoint") {
				require.NotNil(t, cfg.discoveredEndpoint)
			}
			cfg.discoveredEndpoint = nil

			require.Equal(t, tt.cfg, cfg)
		})
	}
}

// TestReceiveBufferSize_DoesNotMutateDefaultClientACK guards against options
// mutating the shared uacp.DefaultClientACK (which previously broke later
// HEL/ACK handshakes with "message too large: 57 > 5 bytes").
func TestReceiveBufferSize_DoesNotMutateDefaultClientACK(t *testing.T) {
	t.Parallel()
	before := *uacp.DefaultClientACK
	_, err := ApplyConfig(ReceiveBufferSize(5), SendBufferSize(7), MaxMessageSize(9), MaxChunkCount(11))
	require.NoError(t, err)
	require.Equal(t, before, *uacp.DefaultClientACK)
}

func TestValidateServerCertificate(t *testing.T) {
	t.Parallel()
	// Generate a self-signed CA certificate for testing.
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	caCert, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)

	// Generate a server certificate signed by the CA.
	serverKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	serverTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "Test Server"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment | x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, caTemplate, &serverKey.PublicKey, caKey)
	require.NoError(t, err)

	// Generate an expired server certificate signed by the CA.
	expiredTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "Expired Server"},
		NotBefore:    time.Now().Add(-48 * time.Hour),
		NotAfter:     time.Now().Add(-24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment | x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment,
	}
	expiredDER, err := x509.CreateCertificate(rand.Reader, expiredTemplate, caTemplate, &serverKey.PublicKey, caKey)
	require.NoError(t, err)

	tests := []struct {
		name         string
		der          []byte
		securityMode ua.MessageSecurityMode
		cfg          *Config
		wantErr      string
	}{
		{
			name:         "SecurityModeNone skips validation",
			der:          serverDER,
			securityMode: ua.MessageSecurityModeNone,
			cfg:          newConfig(),
		},
		{
			name:         "InsecureSkipVerify skips validation",
			der:          serverDER,
			securityMode: ua.MessageSecurityModeSignAndEncrypt,
			cfg: func() *Config {
				c := newConfig()
				c.certValidator.insecureSkipVerify = true
				return c
			}(),
		},
		{
			name:         "no trust config rejects untrusted cert",
			der:          serverDER,
			securityMode: ua.MessageSecurityModeSign,
			cfg:          newConfig(),
			wantErr:      "opcua: server certificate validation failed:",
		},
		{
			name:         "trusted CA validates successfully",
			der:          serverDER,
			securityMode: ua.MessageSecurityModeSignAndEncrypt,
			cfg: func() *Config {
				c := newConfig()
				c.certValidator.trustedCerts = x509.NewCertPool()
				c.certValidator.trustedCerts.AddCert(caCert)
				c.certValidator.trustedCertsList = []*x509.Certificate{caCert}
				return c
			}(),
		},
		{
			name:         "untrusted cert fails validation",
			der:          serverDER,
			securityMode: ua.MessageSecurityModeSignAndEncrypt,
			cfg: func() *Config {
				c := newConfig()
				// Empty trust pool — server cert is not trusted.
				c.certValidator.trustedCerts = x509.NewCertPool()
				return c
			}(),
			wantErr: "opcua: server certificate validation failed:",
		},
		{
			name:         "expired cert fails validation",
			der:          expiredDER,
			securityMode: ua.MessageSecurityModeSign,
			cfg: func() *Config {
				c := newConfig()
				c.certValidator.trustedCerts = x509.NewCertPool()
				c.certValidator.trustedCerts.AddCert(caCert)
				c.certValidator.trustedCertsList = []*x509.Certificate{caCert}
				return c
			}(),
			wantErr: "opcua: server certificate validation failed:",
		},
		{
			name:         "invalid DER fails",
			der:          []byte("not-a-certificate"),
			securityMode: ua.MessageSecurityModeSign,
			cfg:          newConfig(),
			wantErr:      "opcua: server certificate validation failed:",
		},
		{
			name:         "empty DER is refused",
			der:          nil,
			securityMode: ua.MessageSecurityModeSign,
			cfg:          newConfig(),
			wantErr:      "no certificate",
		},
		{
			name:         "leaf plus intermediate chain validates with trusted CA",
			der:          append(serverDER, caDER...),
			securityMode: ua.MessageSecurityModeSignAndEncrypt,
			cfg: func() *Config {
				c := newConfig()
				c.certValidator.trustedCerts = x509.NewCertPool()
				c.certValidator.trustedCerts.AddCert(caCert)
				c.certValidator.trustedCertsList = []*x509.Certificate{caCert}
				return c
			}(),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.cfg.validateServerCertificate(tt.der, tt.securityMode)
			if tt.wantErr != "" {
				require.Error(t, err)
				require.Contains(t, err.Error(), tt.wantErr)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestValidateServerCertificate_ApplicationURI(t *testing.T) {
	t.Parallel()
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	caCert, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)

	serverKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	appURIParsed, _ := url.Parse("urn:example:server")
	serverTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "Test Server"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment | x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment,
		URIs:         []*url.URL{appURIParsed},
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, caTemplate, &serverKey.PublicKey, caKey)
	require.NoError(t, err)

	trustedConfig := func() *Config {
		c := newConfig()
		c.certValidator.trustedCerts = x509.NewCertPool()
		c.certValidator.trustedCerts.AddCert(caCert)
		c.certValidator.trustedCertsList = []*x509.Certificate{caCert}
		return c
	}

	tests := []struct {
		name    string
		cfg     *Config
		wantErr string
	}{
		{
			name: "matching ApplicationURI passes",
			cfg: func() *Config {
				c := trustedConfig()
				c.certValidator.serverApplicationURI = "urn:example:server"
				return c
			}(),
		},
		{
			name: "empty expected URI skips ApplicationURI check",
			cfg:  trustedConfig(),
		},
		{
			name: "mismatched ApplicationURI fails",
			cfg: func() *Config {
				c := trustedConfig()
				c.certValidator.serverApplicationURI = "urn:other:server"
				return c
			}(),
			wantErr: "does not contain the server ApplicationURI",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.cfg.validateServerCertificate(serverDER, ua.MessageSecurityModeSign)
			if tt.wantErr != "" {
				require.Error(t, err)
				require.Contains(t, err.Error(), tt.wantErr)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

// TestValidateServerCertificate_KeyUsage: the keyUsage of an RSA server
// certificate that a CA issued, in the step Certificate Usage (OPC 10000-4
// §6.1.3 Table 100, OPC 10000-6 §6.2.2 Table 50). digitalSignature and
// keyEncipherment are needed in every SecurityMode: the OpenSecureChannel
// messages "are signed and encrypted if the SecurityMode is not None (even if
// the SecurityMode is Sign)" (OPC 10000-6 §6.7.4).
func TestValidateServerCertificate_KeyUsage(t *testing.T) {
	t.Parallel()
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	caCert, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)

	serverKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	const full = x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment | x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment
	makeCert := func(usage x509.KeyUsage, critical bool) []byte {
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(2),
			Subject:      pkix.Name{CommonName: "Test Server"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(24 * time.Hour),
		}
		if usage != 0 {
			require.NoError(t, testpki.SetUsage(tmpl, usage, critical, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, false))
		} else {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		}
		der, e := x509.CreateCertificate(rand.Reader, tmpl, caTemplate, &serverKey.PublicKey, caKey)
		require.NoError(t, e)
		return der
	}

	trustedConfig := func(strict bool) *Config {
		c := newConfig()
		c.certValidator.trustedCerts = x509.NewCertPool()
		c.certValidator.trustedCerts.AddCert(caCert)
		c.certValidator.trustedCertsList = []*x509.Certificate{caCert}
		c.certValidator.strictUsage = strict
		return c
	}

	tests := []struct {
		name     string
		der      []byte
		warnings int  // suppressed errors when accepted
		refused  bool // whether suppressed or not
		strict   bool // refused only with StrictServerCertificateUsage
	}{
		{name: "no keyUsage extension is suppressed", der: makeCert(0, false), warnings: 1, strict: true},
		{name: "the uses of Table 50, critical", der: makeCert(full, true)},
		{name: "the uses of Table 50, not critical", der: makeCert(full, false)},
		{name: "digitalSignature and keyEncipherment, not critical", der: makeCert(x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment, false), warnings: 1, strict: true},
		{name: "digitalSignature and keyEncipherment, critical", der: makeCert(x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment, true), refused: true},
		{name: "no keyEncipherment, not critical", der: makeCert(full&^x509.KeyUsageKeyEncipherment, false), refused: true},
		{name: "no digitalSignature, not critical", der: makeCert(full&^x509.KeyUsageDigitalSignature, false), refused: true},
	}

	for _, tt := range tests {
		for _, mode := range []ua.MessageSecurityMode{ua.MessageSecurityModeSign, ua.MessageSecurityModeSignAndEncrypt} {
			for _, strict := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/strict=%v", tt.name, mode, strict), func(t *testing.T) {
					warnings, err := trustedConfig(strict).checkServerCertificate(tt.der, mode)
					if tt.refused || strict && tt.strict {
						require.ErrorIs(t, err, ua.StatusBadCertificateUseNotAllowed)
						require.Empty(t, warnings)
						return
					}
					require.NoError(t, err)
					require.Len(t, warnings, tt.warnings)
					for _, w := range warnings {
						require.ErrorIs(t, w, ua.StatusBadCertificateUseNotAllowed)
					}
				})
			}
		}
	}
}

func TestConfigOptionSmoke(t *testing.T) {
	t.Parallel()
	c, err := NewClient("opc.tcp://example.com:4840", InsecureNoSecurity(),
		WithRetryPolicy(NoRetry()),
		SkipNamespaceUpdate(),
		ApplicationName("app"),
		SessionName("session"),
		AuthPolicyID("anonymous_none"),
	)
	require.NoError(t, err)
	_ = c.Close(context.Background())
}

func TestAuthOptionBranches(t *testing.T) {
	t.Parallel()
	// AuthPolicyID before token creation (defer path)
	{
		cfg := newConfig()
		err := AuthPolicyID("my-policy")(cfg)
		require.NoError(t, err)
		require.Equal(t, "my-policy", cfg.session.PendingPolicyID)

		// Now create token - pending should be applied
		err = AuthAnonymous()(cfg)
		require.NoError(t, err)
		require.Equal(t, "my-policy", cfg.session.UserIdentityToken.(*ua.AnonymousIdentityToken).PolicyID)
	}

	// AuthAnonymous: non-anonymous token already configured → warning, no-op
	{
		cfg := newConfig()
		err := AuthUsername("u", "p")(cfg)
		require.NoError(t, err)
		// Now call AuthAnonymous which should warn and leave the username token in place
		err = AuthAnonymous()(cfg)
		require.NoError(t, err)
		_, ok := cfg.session.UserIdentityToken.(*ua.UserNameIdentityToken)
		require.True(t, ok, "token type should remain UserNameIdentityToken")
	}

	// AuthUsername: non-username token already configured → warning, no-op
	{
		cfg := newConfig()
		err := AuthAnonymous()(cfg)
		require.NoError(t, err)
		err = AuthUsername("u", "p")(cfg)
		require.NoError(t, err)
		_, ok := cfg.session.UserIdentityToken.(*ua.AnonymousIdentityToken)
		require.True(t, ok, "token type should remain AnonymousIdentityToken")
	}

	// AuthCertificate: non-certificate token already configured → warning
	{
		cfg := newConfig()
		err := AuthAnonymous()(cfg)
		require.NoError(t, err)
		err = AuthCertificate([]byte{0x01})(cfg)
		require.NoError(t, err)
		_, ok := cfg.session.UserIdentityToken.(*ua.AnonymousIdentityToken)
		require.True(t, ok, "token type should remain AnonymousIdentityToken")
	}

	// AuthCertificate: token not yet set → X509IdentityToken created
	{
		cfg := newConfig()
		err := AuthCertificate([]byte{0x01})(cfg)
		require.NoError(t, err)
		_, ok := cfg.session.UserIdentityToken.(*ua.X509IdentityToken)
		require.True(t, ok)
	}

	// AuthIssuedToken: non-issued token already configured → warning
	{
		cfg := newConfig()
		err := AuthAnonymous()(cfg)
		require.NoError(t, err)
		err = AuthIssuedToken([]byte{0x01})(cfg)
		require.NoError(t, err)
		_, ok := cfg.session.UserIdentityToken.(*ua.AnonymousIdentityToken)
		require.True(t, ok, "token type should remain AnonymousIdentityToken")
	}

	// AuthIssuedToken: token not yet set → IssuedIdentityToken created
	{
		cfg := newConfig()
		err := AuthIssuedToken([]byte("token-data"))(cfg)
		require.NoError(t, err)
		tok, ok := cfg.session.UserIdentityToken.(*ua.IssuedIdentityToken)
		require.True(t, ok)
		require.Equal(t, []byte("token-data"), tok.TokenData)
	}

	// applyPendingPolicyID: PendingPolicyID empty → no-op
	{
		cfg := newConfig()
		err := AuthAnonymous()(cfg)
		require.NoError(t, err)
		require.Empty(t, cfg.session.PendingPolicyID)
	}
}

func TestLoadPrivateKey_PKCS8NonRSA(t *testing.T) {
	t.Parallel()
	// An ECDSA key in PKCS#8 is the key of an ECC application instance
	// certificate.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	pemBlock := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	f := filepath.Join(t.TempDir(), "ec.pem")
	require.NoError(t, os.WriteFile(f, pemBlock, 0o600))

	got, err := loadPrivateKey(f)
	require.NoError(t, err)
	require.True(t, key.Equal(got))
}

func TestLoadPrivateKey_UnknownPEMType(t *testing.T) {
	t.Parallel()
	pemBlock := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not-a-key")})
	f := filepath.Join(t.TempDir(), "bad.pem")
	require.NoError(t, os.WriteFile(f, pemBlock, 0o600))

	_, err := loadPrivateKey(f)
	require.Error(t, err)
	require.ErrorIs(t, err, goerrors.ErrInvalidPrivateKey)
}

func TestSetCertificate_NoURI(t *testing.T) {
	t.Parallel()
	// Certificate with no URI SAN: setCertificate should succeed without setting ApplicationURI.
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "no-uri"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)

	cfg := newConfig()
	prevURI := cfg.session.ClientDescription.ApplicationURI
	err = setCertificate(der, cfg)
	require.NoError(t, err)
	// ApplicationURI should not be overwritten if cert has no URI SAN.
	require.Equal(t, prevURI, cfg.session.ClientDescription.ApplicationURI)
}
