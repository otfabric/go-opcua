// SPDX-License-Identifier: MIT

package sks

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
)

// ErrEndpoint is in the chain of the error of EndpointDialer.Dial for an
// EndpointDescription that names no SKS to pull keys from: nil, without a
// Server, an ApplicationType other than SERVER (the push model), or
// without a URL (Part 14 §6.2.5.4 Table 40).
var ErrEndpoint = errors.New("pubsub/sks: no SKS to pull keys from")

// ErrKeyCredential is in the chain of the error of EndpointDialer.Dial for an SKS
// whose UserIdentityTokens need a user name and password that there is no
// KeyCredential for.
var ErrKeyCredential = errors.New("pubsub/sks: no KeyCredential for the SKS")

// EndpointDialer opens a session with the SKS an element of the
// SecurityKeyServices of a PubSubGroup or DataSetReader describes (Part 14
// §6.2.5.4 Table 40): GetEndpoints on its Server.DiscoveryUrls in order,
// the SignAndEncrypt endpoint of its SecurityPolicyUri (the best policy
// both support when it is empty), and a check that the endpoint has the
// ApplicationUri of its Server, the main key of the SKS. Table 40 leaves
// the EndpointUrl empty; one that is set is tried when there are no
// DiscoveryUrls (a tolerance).
//
// GetEndpoints is not secured. Without an ApplicationUri, which says what SKS it
// is, the client therefore connects to the host of that URL, with the port and
// path of the endpoint, and the certificate of the endpoint has to be for that
// host (Part 4 §6.1.3 Table 100, Host Name), Bad_CertificateHostNameInvalid
// otherwise.
type EndpointDialer struct {
	// Options are the options of every client: the certificate, key and
	// trust of the application and the user identity the SKS grants
	// the keys to. The security of the selected endpoint is added; its
	// SecurityPolicy and SecurityMode take precedence over those in Options.
	Options []opcua.Option
	// Certificate is the DER certificate given in Options, used to
	// select an endpoint whose policy can use it.
	Certificate []byte
	// AuthType is the user token type of the identity in Options.
	// Default Anonymous.
	AuthType ua.UserTokenType
	// KeyCredentials, if set, returns the KeyCredentials of a ResourceUri,
	// (*server.Server).KeyCredentials for those of a server. With it, a
	// SecurityKeyService that has the UserTokenType USERNAME in its
	// UserIdentityTokens is called with the user name and password of the
	// KeyCredential whose ResourceUri is the ApplicationUri of the SKS and
	// whose ProfileUri is [pubsub.ProfileUserNamePassword] ("the user identity
	// tokens that should be used to connect to the SKS", Part 14 §6.2.5.4
	// Table 40). It is sent over a SignAndEncrypt channel only, and to an
	// endpoint of its EndpointUrls only. Without one, the identity in Options
	// is used if AuthType is in the UserIdentityTokens, else Dial fails with
	// [ErrKeyCredential]. It is called for each Dial.
	KeyCredentials func(resourceURI string) []pubsub.KeyCredential
}

// Dial connects to the SKS ep describes. It is a PullerOptions.Dial.
func (d *EndpointDialer) Dial(ctx context.Context, ep *ua.EndpointDescription) (*opcua.Client, error) {
	if ep == nil || ep.Server == nil {
		return nil, fmt.Errorf("%w: no Server", ErrEndpoint)
	}
	if ep.Server.ApplicationType != ua.ApplicationTypeServer {
		return nil, fmt.Errorf("%w: ApplicationType %v", ErrEndpoint, ep.Server.ApplicationType)
	}
	urls := ep.Server.DiscoveryURLs
	if len(urls) == 0 && ep.EndpointURL != "" {
		urls = []string{ep.EndpointURL}
	}
	if len(urls) == 0 {
		return nil, fmt.Errorf("%w: no DiscoveryUrls", ErrEndpoint)
	}
	var errs []error
	for _, u := range urls {
		c, err := d.dial(ctx, u, ep)
		if err == nil {
			return c, nil
		}
		errs = append(errs, err)
	}
	return nil, errors.Join(errs...)
}

func (d *EndpointDialer) dial(ctx context.Context, discovery string, want *ua.EndpointDescription) (*opcua.Client, error) {
	eps, err := opcua.GetEndpoints(ctx, discovery, d.Options...)
	if err != nil {
		if cred, _ := d.credential(want, discovery); cred != nil {
			attempted(ctx, cred, err)
		}
		return nil, fmt.Errorf("pubsub/sks: GetEndpoints %s: %w", discovery, err)
	}
	ep, err := opcua.SelectEndpoint(eps, want.SecurityPolicyURI, ua.MessageSecurityModeSignAndEncrypt, d.Certificate)
	if err != nil {
		return nil, fmt.Errorf("pubsub/sks: %s: no SignAndEncrypt endpoint for %q: %w", discovery, want.SecurityPolicyURI, err)
	}
	address := ep.EndpointURL
	if uri := want.Server.ApplicationURI; uri != "" {
		if ep.Server == nil || ep.Server.ApplicationURI != uri {
			return nil, fmt.Errorf("pubsub/sks: %s is not the SKS %q: %w", discovery, uri, ua.StatusBadServerURIInvalid)
		}
	} else {
		// The client accepts no other certificate than that of the endpoint.
		address = endpointURL(discovery, ep.EndpointURL)
		if !forHost(ep.ServerCertificate, discovery) {
			return nil, fmt.Errorf("pubsub/sks: the certificate is not for the host of %s: %w", discovery, ua.StatusBadCertificateHostNameInvalid)
		}
	}
	cred, err := d.credential(want, ep.EndpointURL)
	if err != nil {
		return nil, err
	}
	// The endpoint is SignAndEncrypt. Its security is set last again: no option
	// of the application makes it less.
	if cred == nil {
		return openSession(ctx, address, slices.Concat([]opcua.Option{opcua.SecurityFromEndpoint(ep, d.AuthType)}, d.Options,
			[]opcua.Option{opcua.SecurityPolicy(ep.SecurityPolicyURI), opcua.SecurityMode(ep.SecurityMode)}))
	}
	if err := takesUserName(ep); err != nil {
		attempted(ctx, cred, err)
		return nil, fmt.Errorf("pubsub/sks: %s: %w", discovery, err)
	}
	sec := opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeUserName)
	c, err := openSession(ctx, address, slices.Concat([]opcua.Option{sec}, d.Options,
		[]opcua.Option{sec, opcua.AuthUsername(cred.CredentialID, cred.Secret)}))
	attempted(ctx, cred, err)
	return c, err
}

// endpointURL is the EndpointUrl ep with the host of the URL discovery, and
// discovery if ep is none.
func endpointURL(discovery, ep string) string {
	u, err := url.Parse(ep)
	d, derr := url.Parse(discovery)
	if err != nil || derr != nil || u.Host == "" {
		return discovery
	}
	if strings.EqualFold(u.Hostname(), d.Hostname()) {
		return ep
	}
	host := strings.TrimSuffix(d.Host, ":"+d.Port())
	if p := u.Port(); p != "" {
		host += ":" + p
	}
	u.Host = host
	return u.String()
}

// forHost reports whether the certificate der is for the host of the URL address:
// one of its DNS names and IP addresses.
func forHost(der []byte, address string) bool {
	u, err := url.Parse(address)
	if err != nil || u.Hostname() == "" {
		return false
	}
	c, err := uapolicy.LeafCertificate(der)
	if err != nil {
		return false
	}
	host := u.Hostname()
	if ip := net.ParseIP(host); ip != nil && slices.ContainsFunc(c.IPAddresses, ip.Equal) {
		return true
	}
	return slices.ContainsFunc(c.DNSNames, func(n string) bool { return strings.EqualFold(n, host) })
}

// attempted reports the result of an attempt to open a session with cred, unless
// it failed because ctx was canceled.
func attempted(ctx context.Context, cred *pubsub.KeyCredential, err error) {
	if cred.OnAttempt != nil && (err == nil || !errors.Is(ctx.Err(), context.Canceled)) {
		cred.OnAttempt(err)
	}
}

// takesUserName checks that a user name and password may be sent to the endpoint
// ep: only over an encrypted channel, and if it takes them.
func takesUserName(ep *ua.EndpointDescription) error {
	switch {
	case ep.SecurityMode != ua.MessageSecurityModeSignAndEncrypt, ep.SecurityPolicyURI == ua.SecurityPolicyURINone:
		return ua.StatusBadSecurityModeInsufficient
	case !hasToken(ep, ua.UserTokenTypeUserName):
		return ua.StatusBadIdentityTokenInvalid
	}
	return nil
}

func hasToken(ep *ua.EndpointDescription, t ua.UserTokenType) bool {
	return slices.ContainsFunc(ep.UserIdentityTokens, func(p *ua.UserTokenPolicy) bool { return p != nil && p.TokenType == t })
}

// credential returns the KeyCredential to use for the SecurityKeyService want at
// url, nil for the identity in Options.
func (d *EndpointDialer) credential(want *ua.EndpointDescription, url string) (*pubsub.KeyCredential, error) {
	uri := want.Server.ApplicationURI
	if d.KeyCredentials == nil || uri == "" || !hasToken(want, ua.UserTokenTypeUserName) {
		return nil, nil
	}
	for _, c := range d.KeyCredentials(uri) {
		if c.ResourceURI == uri && c.ProfileURI == pubsub.ProfileUserNamePassword && c.CredentialID != "" && c.IsFor(url) {
			return &c, nil
		}
	}
	if hasToken(want, d.AuthType) {
		return nil, nil
	}
	return nil, fmt.Errorf("%w %q at %s", ErrKeyCredential, uri, url)
}

// openSession opens a session at url.
func openSession(ctx context.Context, url string, opts []opcua.Option) (*opcua.Client, error) {
	c, err := opcua.NewClient(url, opts...)
	if err != nil {
		return nil, fmt.Errorf("pubsub/sks: client for %s: %w", url, err)
	}
	if err := c.Connect(ctx); err != nil {
		_ = c.Close(context.WithoutCancel(ctx))
		return nil, fmt.Errorf("pubsub/sks: connect %s: %w", url, err)
	}
	return c, nil
}
