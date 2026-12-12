// SPDX-License-Identifier: MIT

package security

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// TestECC_Impersonate changes the identity of a session on an ECC channel
// (OPC 10000-4 §5.7.3.1). A password needs an ephemeral key of the server,
// which a session without a secret has none of: the client asks for one with
// an ActivateSession of the identity it has (OPC 10000-6 §6.8.2). A session
// that has one, also after a refused password, is activated once.
func TestECC_Impersonate(t *testing.T) {
	var mu sync.Mutex
	var kinds []ua.UserTokenType
	observer := &activationObserver{activated: func(s server.SessionInfo) {
		mu.Lock()
		kinds = append(kinds, s.IdentityType)
		mu.Unlock()
	}}
	f, url := aeadServer(t,
		server.EnableAuthMode(ua.UserTokenTypeUserName),
		server.EnableAuthMode(ua.UserTokenTypeCertificate),
		server.WithUsernameValidator(userValidator),
		server.WithX509UserValidator(func([]byte) error { return nil }),
		server.WithSessionObserver(observer),
	)
	ctx := context.Background()
	const anonymous, username, certificate = ua.UserTokenTypeAnonymous, ua.UserTokenTypeUserName, ua.UserTokenTypeCertificate
	for _, pol := range append(slices.Clone(eccPolicies), aeadPolicies...) {
		t.Run(shortPolicy(pol.uri), func(t *testing.T) {
			mu.Lock()
			kinds = nil
			mu.Unlock()
			ep := endpointFor(t, url, pol.uri, ua.MessageSecurityModeSignAndEncrypt)
			c := newClient(t, url, eccClientOpts(t, ep, pol.curve, anonymous)...)
			s := c.Session()
			alice := func(pass string) error { return c.Impersonate(ctx, opcua.AuthUsername("alice", pass)) }
			user := pki(t).ecc.users[pol.curve]

			require.NoError(t, alice("wonderland"))
			require.ErrorIs(t, alice("wrong"), ua.StatusBadUserAccessDenied)
			require.NoError(t, alice("wonderland"))
			require.NoError(t, c.ActivateSession(ctx, s))
			require.NoError(t, c.Impersonate(ctx, opcua.AuthCertificate(user.cert), opcua.AuthPrivateKeySigner(user.key)))
			require.NoError(t, c.ActivateSession(ctx, s))
			require.NoError(t, alice("wonderland"))
			require.Same(t, s, c.Session())
			dv, err := c.ReadValue(ctx, f.Int32)
			require.NoError(t, err)
			require.Equal(t, int32(42), dv.Value.Value())

			// The SessionObserver is told after the activations.
			want := []ua.UserTokenType{
				anonymous,           // Connect
				anonymous, username, // the key, alice
				username, // alice again
				username,
				certificate, certificate,
				username, // the key that was not used
			}
			require.Eventually(t, func() bool {
				mu.Lock()
				defer mu.Unlock()
				return len(kinds) >= len(want)
			}, 10*time.Second, time.Millisecond)
			mu.Lock()
			defer mu.Unlock()
			require.Equal(t, want, kinds)
		})
	}
}

// activationObserver is a server.SessionObserver of the activations.
type activationObserver struct {
	server.BaseSessionObserver
	activated func(server.SessionInfo)
}

func (o *activationObserver) OnSessionActivated(s server.SessionInfo) { o.activated(s) }
