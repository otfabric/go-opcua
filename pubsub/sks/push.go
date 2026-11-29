// SPDX-License-Identifier: MIT

package sks

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/ua"
)

// PushDialer opens the sessions of a security.KeyPusher with its push
// targets (Part 14 §5.4.5.3 Figure 12, §8.6.1): GetEndpoints on the
// EndpointUrl of the target, the SignAndEncrypt endpoint with its
// SecurityPolicyUri and the transport of that URL, a check that the
// endpoint has its ApplicationUri (Bad_ServerUriInvalid), and a session at
// the EndpointUrl. The client then compares the ApplicationUri with that of
// the server certificate and of the CreateSession response.
type PushDialer struct {
	// Options are the options of every client: the certificate, key and
	// trust of the SKS application. The security of the selected endpoint
	// and the identity of Credentials are added.
	Options []opcua.Option
	// Certificate is the DER certificate given in Options, used to select
	// an endpoint whose policy can use it.
	Certificate []byte
	// Credentials returns the options of the user identity for a target
	// whose UserTokenType is not Anonymous, such as opcua.AuthUsername.
	// Required for such targets; their types go into the UserTokenTypes of
	// the security.KeyPusherConfig.
	Credentials func(ctx context.Context, t security.PushTarget) ([]opcua.Option, error)
}

// Dial connects to the push target t. It is a security.KeyPusherConfig.Dial.
func (d *PushDialer) Dial(ctx context.Context, t security.PushTarget) (security.PushSession, error) {
	auth, identity := ua.UserTokenTypeAnonymous, []opcua.Option{opcua.AuthAnonymous()}
	if t.UserTokenType != nil && t.UserTokenType.TokenType != ua.UserTokenTypeAnonymous {
		auth = t.UserTokenType.TokenType
		if d.Credentials == nil {
			return nil, fmt.Errorf("pubsub/sks: no credentials for push target %q: %w", t.ApplicationURI, ua.StatusBadIdentityTokenInvalid)
		}
		var err error
		if identity, err = d.Credentials(ctx, t); err != nil {
			return nil, fmt.Errorf("pubsub/sks: credentials for push target %q: %w", t.ApplicationURI, err)
		}
	}
	eps, err := opcua.GetEndpoints(ctx, t.EndpointURL, d.Options...)
	if err != nil {
		return nil, fmt.Errorf("pubsub/sks: GetEndpoints %s: %w", t.EndpointURL, err)
	}
	scheme := urlScheme(t.EndpointURL)
	eps = slices.DeleteFunc(slices.Clone(eps), func(ep *ua.EndpointDescription) bool {
		return ep == nil || urlScheme(ep.EndpointURL) != scheme
	})
	ep, err := opcua.SelectEndpoint(eps, t.SecurityPolicyURI, ua.MessageSecurityModeSignAndEncrypt, d.Certificate)
	if err != nil {
		return nil, fmt.Errorf("pubsub/sks: %s: no SignAndEncrypt endpoint for %q: %w", t.EndpointURL, t.SecurityPolicyURI, err)
	}
	if ep.Server == nil || ep.Server.ApplicationURI != t.ApplicationURI {
		return nil, fmt.Errorf("pubsub/sks: %s is not the push target %q: %w", t.EndpointURL, t.ApplicationURI, ua.StatusBadServerURIInvalid)
	}
	opts := []opcua.Option{opcua.AutoReconnect(false), opcua.SecurityFromEndpoint(ep, auth)}
	opts = append(append(opts, d.Options...), identity...)
	c, err := openSession(ctx, t.EndpointURL, opts)
	if err != nil {
		return nil, err
	}
	return pushSession{c}, nil
}

// urlScheme returns the scheme of an endpoint URL.
func urlScheme(s string) string {
	u, err := url.Parse(s)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Scheme)
}

// pushSession is the session of a PushDialer.
type pushSession struct{ c *opcua.Client }

func (s pushSession) SetSecurityKeys(ctx context.Context, securityGroupID string, keys *security.SecurityKeys) error {
	return SetSecurityKeys(ctx, s.c, securityGroupID, keys)
}

func (s pushSession) Close(ctx context.Context) error { return s.c.Close(ctx) }
