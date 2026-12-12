// SPDX-License-Identifier: MIT

package opcua

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"testing"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/ua"
)

func obsoleteEndpoint(policy string, mode ua.MessageSecurityMode, level uint8, tokens ...*ua.UserTokenPolicy) *ua.EndpointDescription {
	return &ua.EndpointDescription{EndpointURL: plainEndpoint, SecurityPolicyURI: policy, SecurityMode: mode, SecurityLevel: level, UserIdentityTokens: tokens}
}

func userName(id, policy string) *ua.UserTokenPolicy {
	return &ua.UserTokenPolicy{PolicyID: id, TokenType: ua.UserTokenTypeUserName, SecurityPolicyURI: policy}
}

// TestAllowObsoleteSecurityPolicies: a client refuses the obsolete policies,
// of the SecureChannel and of the user identity token, however they are
// configured, unless that policy is allowed.
func TestAllowObsoleteSecurityPolicies(t *testing.T) {
	t.Parallel()
	const good = ua.SecurityPolicyURIBasic256Sha256
	for uri, short := range map[string]string{ua.SecurityPolicyURIBasic128Rsa15: "Basic128Rsa15", ua.SecurityPolicyURIBasic256: "Basic256"} {
		other := ua.SecurityPolicyURIBasic256
		if uri == other {
			other = ua.SecurityPolicyURIBasic128Rsa15
		}
		sae := ua.MessageSecurityModeSignAndEncrypt
		for name, opts := range map[string][]Option{
			"SecurityPolicy":       {SecurityPolicy(short), SecurityMode(sae)},
			"SecurityFromEndpoint": {SecurityFromEndpoint(obsoleteEndpoint(uri, sae, 1), ua.UserTokenTypeAnonymous)},
			"user token": {SecurityFromEndpoint(obsoleteEndpoint(good, sae, 1, userName("u", uri)), ua.UserTokenTypeUserName),
				AuthUsername("u", "p")},
			"user token, TLS": {SecurityFromEndpoint(obsoleteEndpoint(ua.SecurityPolicyURINone, ua.MessageSecurityModeNone, 1, userName("u", uri)), ua.UserTokenTypeUserName),
				AuthUsername("u", "p"), InsecureNoSecurity()},
		} {
			_, err := NewClient(plainEndpoint, opts...)
			require.ErrorIs(t, err, errors.ErrObsoleteSecurityPolicy, "%s %s", short, name)
			require.ErrorContains(t, err, uri)
			_, err = NewClient(plainEndpoint, append(opts, AllowObsoleteSecurityPolicies(other))...)
			require.ErrorIs(t, err, errors.ErrObsoleteSecurityPolicy, "%s %s, the other allowed", short, name)
			for _, allow := range []Option{AllowObsoleteSecurityPolicies(uri), AllowObsoleteSecurityPolicies(short), AllowObsoleteSecurityPolicies(other, uri)} {
				_, err = NewClient(plainEndpoint, append(opts, allow)...)
				require.NoError(t, err, "%s %s", short, name)
				_, err = NewClient(plainEndpoint, append([]Option{allow}, opts...)...)
				require.NoError(t, err, "%s %s", short, name)
			}
		}
	}

	// An anonymous token needs no security, whatever its policy says.
	anonymous := &ua.UserTokenPolicy{PolicyID: "a", TokenType: ua.UserTokenTypeAnonymous, SecurityPolicyURI: ua.SecurityPolicyURIBasic256}
	_, err := NewClient(plainEndpoint, SecurityFromEndpoint(obsoleteEndpoint(good, ua.MessageSecurityModeSign, 1, anonymous), ua.UserTokenTypeAnonymous))
	require.NoError(t, err)

	for _, p := range []string{"", "None", "Basic256Sha256", good, "urn:unknown"} {
		_, err := NewClient(plainEndpoint, InsecureNoSecurity(), AllowObsoleteSecurityPolicies(p))
		require.ErrorIs(t, err, errors.ErrInvalidSecurityConfig, p)
	}
}

// TestObsoleteUserTokenPolicy: a UserTokenPolicy with an obsolete security
// policy gives way to another one with security.
func TestObsoleteUserTokenPolicy(t *testing.T) {
	t.Parallel()
	const obsolete, good, none = ua.SecurityPolicyURIBasic256, ua.SecurityPolicyURIBasic256Sha256, ua.SecurityPolicyURINone
	for name, tc := range map[string]struct {
		channel string
		tokens  []*ua.UserTokenPolicy
		want    string
	}{
		"first":                        {good, []*ua.UserTokenPolicy{userName("1", good), userName("2", "")}, "1"},
		"the obsolete one last":        {good, []*ua.UserTokenPolicy{userName("1", obsolete), userName("2", good)}, "2"},
		"the policy of the channel":    {good, []*ua.UserTokenPolicy{userName("1", obsolete), userName("2", "")}, "2"},
		"of an obsolete channel":       {obsolete, []*ua.UserTokenPolicy{userName("1", ""), userName("2", good)}, "2"},
		"not without security":         {good, []*ua.UserTokenPolicy{userName("1", obsolete), userName("2", none)}, "1"},
		"not without, but with":        {good, []*ua.UserTokenPolicy{userName("1", obsolete), userName("2", none), userName("3", good)}, "3"},
		"None first stays":             {good, []*ua.UserTokenPolicy{userName("1", none), userName("2", good)}, "1"},
		"two obsolete":                 {good, []*ua.UserTokenPolicy{userName("1", obsolete), userName("2", ua.SecurityPolicyURIBasic128Rsa15)}, "1"},
		"a channel without, no policy": {none, []*ua.UserTokenPolicy{userName("1", obsolete), userName("2", "")}, "1"},
	} {
		got := selectUserTokenPolicy(obsoleteEndpoint(tc.channel, ua.MessageSecurityModeSign, 1, tc.tokens...), ua.UserTokenTypeUserName)
		require.NotNil(t, got, name)
		require.Equal(t, tc.want, got.PolicyID, name)
	}
	require.Nil(t, selectUserTokenPolicy(obsoleteEndpoint(good, ua.MessageSecurityModeSign, 1, userName("1", good)), ua.UserTokenTypeCertificate))
}

// TestECCUserTokenPolicyWithoutSecurity: a secret is not sent under an ECC policy
// on an endpoint without security (Part 4 §7.41): such a UserTokenPolicy gives way
// to another one with security.
func TestECCUserTokenPolicyWithoutSecurity(t *testing.T) {
	t.Parallel()
	const ecc, rsa, none = ua.SecurityPolicyURIECCNistP256, ua.SecurityPolicyURIBasic256Sha256, ua.SecurityPolicyURINone
	for name, tc := range map[string]struct {
		mode   ua.MessageSecurityMode
		kind   ua.UserTokenType
		tokens []string
		want   string
	}{
		"user name":            {ua.MessageSecurityModeNone, ua.UserTokenTypeUserName, []string{ecc, rsa}, "1"},
		"issued token":         {ua.MessageSecurityModeNone, ua.UserTokenTypeIssuedToken, []string{ecc, rsa}, "1"},
		"not without security": {ua.MessageSecurityModeNone, ua.UserTokenTypeUserName, []string{ecc, none}, "0"},
		"a certificate":        {ua.MessageSecurityModeNone, ua.UserTokenTypeCertificate, []string{ecc, rsa}, "0"},
		"with security":        {ua.MessageSecurityModeSign, ua.UserTokenTypeUserName, []string{ecc, rsa}, "0"},
	} {
		ep := obsoleteEndpoint(none, tc.mode, 0, nil)
		for i, policy := range tc.tokens {
			ep.UserIdentityTokens = append(ep.UserIdentityTokens, &ua.UserTokenPolicy{PolicyID: fmt.Sprint(i), TokenType: tc.kind, SecurityPolicyURI: policy})
		}
		require.Equal(t, tc.want, selectUserTokenPolicy(ep, tc.kind).PolicyID, name)
	}
}

// TestSelectEndpointObsolete: without the name of a policy neither selection
// picks an obsolete one, or a weaker mode in its place.
func TestSelectEndpointObsolete(t *testing.T) {
	t.Parallel()
	p, err := testpki.Get()
	require.NoError(t, err)
	const (
		none = ua.MessageSecurityModeNone
		sign = ua.MessageSecurityModeSign
		sae  = ua.MessageSecurityModeSignAndEncrypt
	)
	plain := obsoleteEndpoint(ua.SecurityPolicyURINone, none, 0)
	goodSign := obsoleteEndpoint(ua.SecurityPolicyURIBasic256Sha256, sign, 3)
	goodSAE := obsoleteEndpoint(ua.SecurityPolicyURIBasic256Sha256, sae, 4)
	rsa15 := obsoleteEndpoint(ua.SecurityPolicyURIBasic128Rsa15, sae, 10)
	b256Sign := obsoleteEndpoint(ua.SecurityPolicyURIBasic256, sign, 8)
	b256Low := obsoleteEndpoint(ua.SecurityPolicyURIBasic256, sae, 1)
	for name, tc := range map[string]struct {
		eps    []*ua.EndpointDescription
		policy string
		mode   ua.MessageSecurityMode
		want   *ua.EndpointDescription // nil: refused for the obsolete policy
	}{
		"ranked first":               {[]*ua.EndpointDescription{rsa15, goodSign, goodSAE, plain}, "", 0, goodSAE},
		"only the obsolete one":      {[]*ua.EndpointDescription{rsa15}, "", 0, nil},
		"not None in its place":      {[]*ua.EndpointDescription{b256Sign, plain}, "", 0, nil},
		"not a weaker mode":          {[]*ua.EndpointDescription{b256Sign, rsa15, goodSign}, "", 0, nil},
		"as strong a mode":           {[]*ua.EndpointDescription{b256Sign, goodSign, plain}, "", 0, goodSign},
		"ranked last":                {[]*ua.EndpointDescription{b256Low, goodSign}, "", 0, goodSign},
		"by mode":                    {[]*ua.EndpointDescription{rsa15, goodSign, goodSAE}, "", sae, goodSAE},
		"by mode, only the obsolete": {[]*ua.EndpointDescription{rsa15, goodSign}, "", sae, nil},
		"by mode, another":           {[]*ua.EndpointDescription{rsa15, goodSign}, "", sign, goodSign},
		"by name":                    {[]*ua.EndpointDescription{goodSAE, rsa15}, "Basic128Rsa15", 0, rsa15},
		"by name and mode":           {[]*ua.EndpointDescription{goodSAE, b256Sign, b256Low}, "Basic256", sae, b256Low},
	} {
		for what, sel := range map[string]func() (*ua.EndpointDescription, error){
			"opcua": func() (*ua.EndpointDescription, error) {
				return SelectEndpoint(tc.eps, tc.policy, tc.mode, p.ClientCert)
			},
			"transport": func() (*ua.EndpointDescription, error) {
				return SelectEndpointForTransport(tc.eps, ua.TransportProfileUATCP, tc.policy, tc.mode, p.ClientCert)
			},
			"ua": func() (*ua.EndpointDescription, error) {
				return ua.SelectEndpoint(append([]*ua.EndpointDescription(nil), tc.eps...), tc.policy, tc.mode)
			},
		} {
			got, err := sel()
			if tc.want == nil {
				require.ErrorIs(t, err, errors.ErrNoMatchingEndpoint, "%s: %s", what, name)
				require.ErrorIs(t, err, errors.ErrObsoleteSecurityPolicy, "%s: %s", what, name)
				continue
			}
			require.NoError(t, err, "%s: %s", what, name)
			require.Same(t, tc.want, got, "%s: %s", what, name)
		}
	}
}

// TestObsoleteSecurityPolicyWarning: every connection attempt logs each
// obsolete policy it uses once.
func TestObsoleteSecurityPolicyWarning(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for name, tc := range map[string]struct {
		opts []Option
		want int
	}{
		"none":    {[]Option{InsecureNoSecurity()}, 0},
		"channel": {[]Option{SecurityPolicy("Basic256"), SecurityMode(ua.MessageSecurityModeSign), AllowObsoleteSecurityPolicies("Basic256")}, 1},
		"both the same": {[]Option{SecurityFromEndpoint(obsoleteEndpoint(ua.SecurityPolicyURIBasic256, ua.MessageSecurityModeSign, 1, userName("u", "")), ua.UserTokenTypeUserName),
			AllowObsoleteSecurityPolicies("Basic256")}, 1},
		"both": {[]Option{SecurityFromEndpoint(obsoleteEndpoint(ua.SecurityPolicyURIBasic256, ua.MessageSecurityModeSign, 1, userName("u", ua.SecurityPolicyURIBasic128Rsa15)), ua.UserTokenTypeUserName),
			AllowObsoleteSecurityPolicies("Basic256", "Basic128Rsa15")}, 2},
	} {
		var log bytes.Buffer
		c, err := NewClient(plainEndpoint, append(tc.opts, WithLogger(slog.New(callback.SyncHandler{Handler: slog.NewTextHandler(&log, nil)})))...)
		require.NoError(t, err, name)
		require.Error(t, c.Dial(ctx), name)
		require.Equal(t, tc.want, bytes.Count(log.Bytes(), []byte("level=WARN msg=\"using an obsolete security policy\"")), name)
	}
}
