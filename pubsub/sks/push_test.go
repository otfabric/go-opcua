// SPDX-License-Identifier: MIT

package sks

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/ua"
)

func testPushDialer(t *testing.T) *PushDialer {
	t.Helper()
	p, err := testpki.Get()
	require.NoError(t, err)
	return &PushDialer{
		Options: []opcua.Option{
			opcua.Certificate(p.ClientCert), opcua.PrivateKey(p.ClientKey), opcua.TrustedCertificates(p.ServerCertX509),
		},
		Certificate: p.ClientCert,
		Credentials: func(context.Context, security.PushTarget) ([]opcua.Option, error) {
			return []opcua.Option{opcua.AuthUsername("pub", "pw")}, nil
		},
	}
}

func testPushTarget(url string) security.PushTarget {
	return security.PushTarget{
		ApplicationURI: testpki.ServerAppURI, EndpointURL: url, SecurityPolicyURI: policy256,
		UserTokenType:     &ua.UserTokenPolicy{TokenType: ua.UserTokenTypeUserName},
		RequestedKeyCount: 3, RetryInterval: 100 * time.Millisecond,
	}
}

func newRing(t *testing.T, s *sksServer) *security.KeyRing {
	t.Helper()
	policy, err := security.PolicyByURI(security.PolicyURIAes128CTR)
	require.NoError(t, err)
	ring := security.NewKeyRing("sg", policy)
	s.rings.Add(ring)
	return ring
}

// TestKeyPusher pushes the keys of a SecurityGroup to a server over a
// SignAndEncrypt channel, follows a key rotation, and keeps a target that
// refuses the keys apart.
func TestKeyPusher(t *testing.T) {
	ks := newKeyService(t, time.Second, 2)
	target := startSKS(t, newKeyService(t, time.Hour, 1)) // a Server with SetSecurityKeys
	ring := newRing(t, target)
	d := testPushDialer(t)
	var mu sync.Mutex
	var errs []error
	p, err := security.NewKeyPusher(ks, security.KeyPusherConfig{
		Dial:           d.Dial,
		UserTokenTypes: []ua.UserTokenType{ua.UserTokenTypeUserName},
		OnError: func(_, _ string, err error) {
			mu.Lock()
			defer mu.Unlock()
			errs = append(errs, err)
		},
	})
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = p.Close() })
	require.NoError(t, p.AddPushTarget(testPushTarget(target.url)))
	_, err = p.ConnectSecurityGroup(testpki.ServerAppURI, "sg")
	require.NoError(t, err)

	require.Eventually(t, func() bool { return ring.CurrentTokenID() >= 3 }, 30*time.Second, 10*time.Millisecond, "keys pushed after two rotations")
	src, err := ks.KeySource("sg")
	require.NoError(t, err)
	var now *security.Keys
	require.Eventually(t, func() bool {
		now, err = ring.CurrentKeys()
		return err == nil
	}, 10*time.Second, 10*time.Millisecond)
	want, err := src.KeysForToken(now.TokenID)
	require.NoError(t, err)
	require.Equal(t, want, now)
	st, ok := p.PushTarget(testpki.ServerAppURI)
	require.True(t, ok)
	require.NotZero(t, st.LastPushExecutionTime)
	mu.Lock()
	require.Empty(t, errs)
	mu.Unlock()

	// The target has no such group any more: Bad_NotFound (§9.1.3.3).
	target.rings.Remove("sg")
	require.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(errs) > 1 && errors.Is(errs[0], ua.StatusBadNotFound)
	}, 30*time.Second, 10*time.Millisecond, "the push is tried again")
	require.NoError(t, p.Close())
}

// TestPushDialer: the targets PushDialer refuses.
func TestPushDialer(t *testing.T) {
	s := startSKS(t, newKeyService(t, time.Hour, 1))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	d := testPushDialer(t)

	// "The default is Anonymous": with the application identity only, which
	// the DefaultAuthorizer of this target does not take.
	anon := testPushTarget(s.url)
	anon.UserTokenType = nil
	newRing(t, s)
	sess, err := d.Dial(ctx, anon)
	require.NoError(t, err)
	keys, err := s.ks.GetSecurityKeys("sg", 0, 0)
	require.NoError(t, err)
	err = sess.SetSecurityKeys(ctx, "sg", keys)
	require.ErrorIs(t, err, ua.StatusBadUserAccessDenied)
	require.NoError(t, sess.Close(ctx))

	other := testPushTarget(s.url)
	other.ApplicationURI = "urn:other"
	_, err = d.Dial(ctx, other)
	require.ErrorIs(t, err, ua.StatusBadServerURIInvalid)

	policy := testPushTarget(s.url)
	policy.SecurityPolicyURI = ua.SecurityPolicyURIAes256Sha256RsaPss
	_, err = d.Dial(ctx, policy)
	require.ErrorContains(t, err, "no SignAndEncrypt endpoint")

	_, err = d.Dial(ctx, testPushTarget("opc.tcp://127.0.0.1:1"))
	require.ErrorContains(t, err, "GetEndpoints")

	noCred := *d
	noCred.Credentials = nil
	_, err = noCred.Dial(ctx, testPushTarget(s.url))
	require.ErrorIs(t, err, ua.StatusBadIdentityTokenInvalid)
	badCred := *d
	badCred.Credentials = func(context.Context, security.PushTarget) ([]opcua.Option, error) {
		return nil, errors.New("vault sealed")
	}
	_, err = badCred.Dial(ctx, testPushTarget(s.url))
	require.ErrorContains(t, err, "vault sealed")
	badCred.Credentials = func(context.Context, security.PushTarget) ([]opcua.Option, error) {
		return []opcua.Option{opcua.AuthUsername("pub", "wrong")}, nil
	}
	_, err = badCred.Dial(ctx, testPushTarget(s.url))
	require.Error(t, err, "a session the target refuses")

	require.Empty(t, urlScheme("%zz://"))
}
