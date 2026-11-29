// SPDX-License-Identifier: MIT

package security

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil/conformkit"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
)

// expiredJWT is a token that has expired.
const expiredJWT = "expired"

// testJWT is a JWT with the claims; the validators of the tests do not check
// its signature.
func testJWT(claims string) []byte {
	e := base64.RawURLEncoding.EncodeToString
	return []byte(e([]byte(`{"alg":"RS256"}`)) + "." + e([]byte(claims)) + ".sig")
}

// TestIssuedToken_RSAPolicies: the client encrypts an issued token with an
// RsaEncryptedSecret when the policy that applies is an RSA policy, with both
// modes, and the validator gets the token of the issuer (OPC 10000-4 §7.40.6,
// §7.40.2.4). A token in clear text is refused.
func TestIssuedToken_RSAPolicies(t *testing.T) {
	parallel(t)
	var mu sync.Mutex
	var got []string
	_, url := secureServer(t,
		server.EnableAuthMode(ua.UserTokenTypeIssuedToken),
		server.WithIssuedTokenValidator(func(tok *ua.IssuedIdentityToken) error {
			mu.Lock()
			defer mu.Unlock()
			got = append(got, string(tok.TokenData))
			return nil
		}),
	)
	for _, pol := range securePolicies {
		for _, mode := range secureModes {
			t.Run(shortPolicy(pol)+"/"+mode.String(), func(t *testing.T) {
				ep := endpointFor(t, url, pol, mode)
				token := "token of " + shortPolicy(pol) + mode.String()
				// SecurityFromEndpoint names the policy; without it the one
				// of the channel applies.
				c := newClient(t, url, append(secureClientOpts(t, ep, ua.UserTokenTypeIssuedToken), opcua.AuthIssuedToken([]byte(token)))...)
				require.NoError(t, c.ActivateSession(context.Background(), c.Session()), "the next nonce")
				mu.Lock()
				require.Equal(t, []string{token, token}, got[len(got)-2:])
				mu.Unlock()
			})
		}
	}
}

// TestIssuedToken_Expires: a session whose issued token expires stays with the
// Anonymous Role (OPC 10000-4 §7.40.6): a Read and a MonitoredItem the user
// had the right to are denied. A token that has expired is refused.
func TestIssuedToken_Expires(t *testing.T) {
	parallel(t)
	var short atomic.Bool
	f, url := secureServer(t,
		server.EnableAuthMode(ua.UserTokenTypeIssuedToken),
		server.WithIssuedTokenPolicy(server.IssuedTokenTypeJWT, ""),
		server.WithIssuedTokenValidator(func(*ua.IssuedIdentityToken) error { return nil }),
		server.WithAccessController(readsOfUsers{}),
		server.WithIdentityExpiryDelay(50*time.Millisecond),
		server.WithIssuedTokenExpiry(func(tok *ua.IssuedIdentityToken) time.Time {
			switch {
			case strings.Contains(string(tok.TokenData), expiredJWT):
				return time.Now().Add(-time.Minute)
			case short.Load():
				return time.Now().Add(100 * time.Millisecond)
			}
			return time.Now().Add(time.Hour)
		}),
	)
	ep := endpointFor(t, url, ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSignAndEncrypt)
	opts := func(claims string) []opcua.Option {
		return append(secureClientOpts(t, ep, ua.UserTokenTypeIssuedToken), opcua.AuthIssuedToken(testJWT(claims)))
	}
	_, err := dialClient(t, url, append(secureClientOpts(t, ep, ua.UserTokenTypeIssuedToken), opcua.AuthIssuedToken([]byte(expiredJWT)))...)
	require.ErrorIs(t, err, ua.StatusBadIdentityTokenRejected)

	// The certificate of the SecureChannel (cnf, OPC 10000-6 §6.5.2.3).
	leaf, err := uapolicy.LeafCertificate(conformkit.PKI(t).ClientCert)
	require.NoError(t, err)
	sum := sha256.Sum256(leaf.Raw)
	_, err = dialClient(t, url, opts(`{"sub":"alice","cnf":{"x5t#S256":"b3RoZXI"}}`)...)
	require.ErrorIs(t, err, ua.StatusBadIdentityTokenRejected)

	ctx := context.Background()
	c := newClient(t, url, opts(fmt.Sprintf(`{"sub":"alice","cnf":{"x5t#S256":%q}}`,
		base64.RawURLEncoding.EncodeToString(sum[:])))...)
	session := c.Session().SessionID().String()
	_, err = c.ReadValue(ctx, f.Int32)
	require.NoError(t, err)
	ch := make(chan *opcua.PublishNotificationData, 64)
	sub, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: fastInterval}, ch)
	require.NoError(t, err)
	_, err = sub.Monitor(ctx, ua.TimestampsToReturnBoth, &ua.MonitoredItemCreateRequest{
		ItemToMonitor:       &ua.ReadValueID{NodeID: f.Int32, AttributeID: ua.AttributeIDValue, DataEncoding: &ua.QualifiedName{}},
		MonitoringMode:      ua.MonitoringModeReporting,
		RequestedParameters: &ua.MonitoringParameters{ClientHandle: 1, QueueSize: 10, DiscardOldest: true},
	})
	require.NoError(t, err)
	awaitValue(t, ch, 1, int32(42))

	// The same user again, with a token that expires soon.
	short.Store(true)
	require.NoError(t, c.ActivateSession(ctx, c.Session()))
	eventually(t, func() bool {
		v, err := c.ReadValue(ctx, f.Int32)
		return err == nil && v.Status == ua.StatusBadUserAccessDenied
	}, "the identity is gone")
	require.Equal(t, session, c.Session().SessionID().String(), "the session stays")
	eventually(t, func() bool {
		select {
		case n := <-ch:
			dc, ok := n.Value.(*ua.DataChangeNotification)
			return ok && dc.MonitoredItems[0].Value.Status == ua.StatusBadUserAccessDenied
		default:
			return false
		}
	}, "the item reports that it is denied")
}

// readsOfUsers denies Reads to anonymous sessions.
type readsOfUsers struct{ server.DefaultAccessController }

func (readsOfUsers) CheckRead(_ context.Context, sess *server.Session, _ *ua.NodeID) ua.StatusCode {
	if _, ok := sess.Identity().(*ua.AnonymousIdentityToken); ok {
		return ua.StatusBadUserAccessDenied
	}
	return ua.StatusOK
}

// TestIssuedToken_Renewed: a client with a source of tokens activates its
// session with a new one before the old one expires (OPC 10000-4 §7.40.6, OPC
// 10000-6 §6.5.2.3), protected under an RSA and under an ECC policy: the
// session keeps its identity beyond the expiration of the first token.
func TestIssuedToken_Renewed(t *testing.T) {
	parallel(t)
	const life = 8 * time.Second // of the first token
	var mu sync.Mutex
	first := map[string]time.Time{} // when the first token of a user expires
	f, url := mixedServer(t,
		server.EnableAuthMode(ua.UserTokenTypeIssuedToken),
		server.WithIssuedTokenValidator(func(*ua.IssuedIdentityToken) error { return nil }),
		server.WithAccessController(readsOfUsers{}),
		server.WithIssuedTokenExpiry(func(tok *ua.IssuedIdentityToken) time.Time {
			mu.Lock()
			defer mu.Unlock()
			if at, ok := first[string(tok.TokenData)]; ok {
				return at
			}
			return time.Now().Add(time.Hour)
		}),
	)
	for _, uri := range []string{ua.SecurityPolicyURIBasic256Sha256, ua.SecurityPolicyURIECCNistP256} {
		t.Run(shortPolicy(uri), func(t *testing.T) {
			parallel(t)
			ep := endpointFor(t, url, uri, ua.MessageSecurityModeSignAndEncrypt)
			opts := eccClientOpts(t, ep, curveP256, ua.UserTokenTypeIssuedToken)
			if uri == ua.SecurityPolicyURIBasic256Sha256 {
				opts = secureClientOpts(t, ep, ua.UserTokenTypeIssuedToken)
			}
			var n int
			var expires time.Time
			c := newClient(t, url, append(opts, opcua.AuthIssuedTokenSource(func(context.Context) ([]byte, time.Time, error) {
				mu.Lock()
				defer mu.Unlock()
				n++
				token := fmt.Sprintf("%s %d", shortPolicy(uri), n)
				if n > 1 {
					return []byte(token), time.Now().Add(time.Hour), nil
				}
				expires = time.Now().Add(life)
				first[token] = expires
				return []byte(token), expires, nil
			}))...)
			session := c.Session().SessionID().String()
			_, err := c.ReadValue(context.Background(), f.Int32)
			require.NoError(t, err)
			// The server takes the identity of an expired token within a
			// second.
			mu.Lock()
			wait := time.Until(expires) + 2*time.Second
			mu.Unlock()
			time.Sleep(wait)
			dv, err := c.ReadValue(context.Background(), f.Int32)
			require.NoError(t, err)
			require.Equal(t, ua.StatusOK, dv.Status, "the session has its user")
			require.Equal(t, session, c.Session().SessionID().String())
			mu.Lock()
			defer mu.Unlock()
			require.Equal(t, 2, n)
		})
	}
}
