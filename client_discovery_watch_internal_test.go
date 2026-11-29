// SPDX-License-Identifier: MIT

package opcua

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

// TestWatchDiscoveryInterval: the calls are interval apart, counted from the
// end of the call before and of the body of the loop, at least 100 ms and by
// default a minute; a done ctx ends the pause at once.
func TestWatchDiscoveryInterval(t *testing.T) {
	t.Parallel()
	for interval, want := range map[time.Duration]time.Duration{
		0:                    DefaultDiscoveryWatchInterval,
		-time.Second:         DefaultDiscoveryWatchInterval,
		time.Millisecond:     minDiscoveryWatchInterval,
		10 * time.Second:     10 * time.Second,
		365 * 24 * time.Hour: 365 * 24 * time.Hour,
	} {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*want+want/2+4*time.Second)
			defer cancel()
			const duration = time.Second // of a call
			var starts []time.Duration
			begin := time.Now()
			var last error
			for _, err := range watchDiscovery(ctx, interval,
				func(context.Context) ([]*int, error) {
					starts = append(starts, time.Since(begin))
					time.Sleep(duration)
					return []*int{nil, new(int)}, nil
				},
				func(i *int) int { return *i },
				func(list, added, removed []*int) (int, bool) {
					require.Len(t, list, 1, "without the nil element")
					return 0, len(added)+len(removed) > 0
				}) {
				last = err
			}
			require.ErrorIs(t, last, context.DeadlineExceeded)
			require.Equal(t, 3*want+want/2+4*time.Second, time.Since(begin))
			require.GreaterOrEqual(t, len(starts), 4)
			for i, s := range starts {
				require.Equal(t, time.Duration(i)*(want+duration), s)
			}
		})
	}
}

// TestWatchDiscoveryCancelledCall: the call that ctx ends is no error of the
// watch, and neither is its result.
func TestWatchDiscoveryCancelledCall(t *testing.T) {
	t.Parallel()
	for _, callErr := range []error{nil, errors.New("cancelled")} {
		ctx, cancel := context.WithCancel(context.Background())
		var errs []error
		for _, err := range watchDiscovery(ctx, 0,
			func(context.Context) ([]*int, error) {
				cancel()
				return []*int{new(int)}, callErr
			},
			func(i *int) int { return *i },
			func(list, _, _ []*int) (int, bool) { return len(list), true }) {
			errs = append(errs, err)
		}
		require.Equal(t, []error{context.Canceled}, errs)
	}
}

func TestServerKey(t *testing.T) {
	t.Parallel()
	require.Equal(t, "urn:a", serverKey(&ua.ApplicationDescription{ApplicationURI: "urn:a", DiscoveryURLs: []string{"x"}}))
	require.NotEqual(t,
		serverKey(&ua.ApplicationDescription{DiscoveryURLs: []string{"x"}}),
		serverKey(&ua.ApplicationDescription{DiscoveryURLs: []string{"y"}}))
}

// TestEndpointKey: the fields of Part 4 §5.5.1 and the server certificate
// tell two endpoints apart, all others do not.
func TestEndpointKey(t *testing.T) {
	t.Parallel()
	endpoint := func(change func(ep *ua.EndpointDescription)) endpointKey {
		ep := &ua.EndpointDescription{
			EndpointURL:         "opc.tcp://host:4840",
			Server:              &ua.ApplicationDescription{ApplicationURI: "urn:a"},
			ServerCertificate:   []byte{1},
			SecurityMode:        ua.MessageSecurityModeSign,
			SecurityPolicyURI:   ua.SecurityPolicyURIBasic256Sha256,
			TransportProfileURI: "transport",
			SecurityLevel:       1,
			UserIdentityTokens: []*ua.UserTokenPolicy{
				{PolicyID: "1", TokenType: ua.UserTokenTypeAnonymous},
				{PolicyID: "2", TokenType: ua.UserTokenTypeUserName},
			},
		}
		change(ep)
		return newEndpointKey(ep)
	}
	same := endpoint(func(*ua.EndpointDescription) {})
	for name, change := range map[string]func(ep *ua.EndpointDescription){
		"EndpointUrl":         func(ep *ua.EndpointDescription) { ep.EndpointURL = "opc.tcp://host:4841" },
		"ApplicationUri":      func(ep *ua.EndpointDescription) { ep.Server.ApplicationURI = "urn:b" },
		"no application":      func(ep *ua.EndpointDescription) { ep.Server = nil },
		"ServerCertificate":   func(ep *ua.EndpointDescription) { ep.ServerCertificate = []byte{2} },
		"SecurityMode":        func(ep *ua.EndpointDescription) { ep.SecurityMode = ua.MessageSecurityModeSignAndEncrypt },
		"SecurityPolicyUri":   func(ep *ua.EndpointDescription) { ep.SecurityPolicyURI = ua.SecurityPolicyURINone },
		"TransportProfileUri": func(ep *ua.EndpointDescription) { ep.TransportProfileURI = "" },
		"SecurityLevel":       func(ep *ua.EndpointDescription) { ep.SecurityLevel = 2 },
		"a token less":        func(ep *ua.EndpointDescription) { ep.UserIdentityTokens = ep.UserIdentityTokens[:1] },
		"policyId":            func(ep *ua.EndpointDescription) { ep.UserIdentityTokens[0].PolicyID = "3" },
		"tokenType":           func(ep *ua.EndpointDescription) { ep.UserIdentityTokens[0].TokenType = ua.UserTokenTypeCertificate },
		"issuedTokenType":     func(ep *ua.EndpointDescription) { ep.UserIdentityTokens[0].IssuedTokenType = "jwt" },
		"issuerEndpointUrl":   func(ep *ua.EndpointDescription) { ep.UserIdentityTokens[0].IssuerEndpointURL = "x" },
		"token policy":        func(ep *ua.EndpointDescription) { ep.UserIdentityTokens[0].SecurityPolicyURI = "x" },
	} {
		require.NotEqual(t, same, endpoint(change), name)
	}
	for name, change := range map[string]func(ep *ua.EndpointDescription){
		"token order": func(ep *ua.EndpointDescription) {
			t := ep.UserIdentityTokens
			ep.UserIdentityTokens = []*ua.UserTokenPolicy{t[1], nil, t[0]}
		},
		"ApplicationName": func(ep *ua.EndpointDescription) { ep.Server.ApplicationName = ua.NewLocalizedText("x") },
		"DiscoveryUrls":   func(ep *ua.EndpointDescription) { ep.Server.DiscoveryURLs = []string{"x"} },
	} {
		require.Equal(t, same, endpoint(change), name)
	}
}
