// SPDX-License-Identifier: MIT

package pubsubchaos

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/chaoskit"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/pubsub/sks"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// startPushTarget starts a server whose SetSecurityKeys puts keys into rings.
func startPushTarget(t *testing.T, rings *security.KeyRings) *server.Server {
	t.Helper()
	p, err := testpki.Get()
	if err != nil {
		t.Fatal(err)
	}
	srv, err := server.New(
		server.EndPoint("localhost", 0),
		server.Certificate(p.ServerCert),
		server.PrivateKey(p.ServerKey),
		server.EnableSecurity(sksPolicy, sksMode),
		testutil.TrustTestClients(), // the SKS that pushes presents the client certificate of the test PKI
		server.EnableAuthMode(ua.UserTokenTypeUserName),
		server.WithUsernameValidator(func(user, pass string) error {
			if user == "pub" && pass == "pw" {
				return nil
			}
			return errors.New("denied")
		}),
		testutil.AdminRoles(),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.EnableSecurityKeyPush(rings); err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	cleanup.Register(t, func() { _ = srv.Close() })
	return srv
}

// TestChaosSKSPushOutage pushes the keys of a publisher from an SKS while the
// keys rotate (Part 14 §8.6), through a proxy that disturbs the connection of
// the pushes. A disturbance that is over before the future keys of the
// publisher are used up loses no message; one that lasts until the key of the
// publisher has expired stops it, and the SKS gives it the current keys on its
// own once it can reach it again.
func TestChaosSKSPushOutage(t *testing.T) {
	t.Parallel()
	seed := chaoskit.Seed(t)
	rng := rand.New(rand.NewSource(seed))
	const life = 500 * time.Millisecond
	const future = 4
	ks := keyService(t, "sg", security.PolicyURIAes128CTR, life, future, 3)
	policy, err := security.PolicyByURI(security.PolicyURIAes128CTR)
	if err != nil {
		t.Fatal(err)
	}
	rings := &security.KeyRings{}
	ring := security.NewKeyRing("sg", policy)
	rings.Add(ring)
	target := startPushTarget(t, rings)
	proxy := testutil.NewChaosProxy(t, fmt.Sprintf("localhost:%d", target.Port()), seed)

	pki, err := testpki.Get()
	if err != nil {
		t.Fatal(err)
	}
	dialer := &sks.PushDialer{
		Options:     []opcua.Option{opcua.Certificate(pki.ClientCert), opcua.PrivateKey(pki.ClientKey), opcua.TrustedCertificates(pki.ServerCertX509)},
		Certificate: pki.ClientCert,
		Credentials: func(context.Context, security.PushTarget) ([]opcua.Option, error) {
			return []opcua.Option{opcua.AuthUsername("pub", "pw")}, nil
		},
	}
	var fails atomic.Int64
	pusher, err := security.NewKeyPusher(ks, security.KeyPusherConfig{
		Dial:           dialer.Dial,
		UserTokenTypes: []ua.UserTokenType{ua.UserTokenTypeUserName},
		Timeout:        5 * time.Second,
		OnError:        func(string, string, error) { fails.Add(1) },
	})
	if err != nil {
		t.Fatal(err)
	}
	cleanup.Register(t, func() { _ = pusher.Close() })
	if err := pusher.AddPushTarget(security.PushTarget{
		ApplicationURI: testpki.ServerAppURI, EndpointURL: proxy.EndpointURL(), SecurityPolicyURI: sksPolicy,
		UserTokenType:     &ua.UserTokenPolicy{TokenType: ua.UserTokenTypeUserName},
		RequestedKeyCount: future + 1, RetryInterval: 100 * time.Millisecond,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := pusher.ConnectSecurityGroup(testpki.ServerAppURI, "sg"); err != nil {
		t.Fatal(err)
	}

	p := newUDPPair(t, seed, pairOpts{writers: 2, mode: ua.MessageSecurityModeSignAndEncrypt, pubKeys: ring, subKeys: keySource(t, ks, "sg")})
	p.chk.waitGrowth(t, 5, p.readers...)
	sub := compID(t, p.sub, pubsub.KindConnection, "sub")
	group := compID(t, p.pub, pubsub.KindWriterGroup, "wg")
	// inSync waits until the publisher has the keys of the SKS, pushed since.
	inSync := func(what string) {
		t.Helper()
		since := time.Now()
		if !chaoskit.Eventually(settle, func() bool {
			st, ok := pusher.PushTarget(testpki.ServerAppURI)
			cur, err := ks.CurrentTokenID("sg")
			return ok && err == nil && st.LastPushExecutionTime.After(since) && ring.CurrentTokenID() == cur
		}) {
			t.Fatalf("%s: the pushes did not recover", what)
		}
	}
	inSync("before the faults")

	faults := []struct {
		name  string
		apply func()
	}{
		{"refuse", func() { proxy.SetRefuse(true); proxy.DropAll() }},
		{"drop", proxy.DropAll},
		{"swallow the response", func() { proxy.SetBlackhole(testutil.ServerToClient, true) }},
		{"swallow the request", func() { proxy.SetBlackhole(testutil.ClientToServer, true) }},
		{"truncate", func() { proxy.TruncateNext(testutil.Direction(rng.Intn(2)), 1+rng.Intn(4096)) }},
		{"corrupt", func() { proxy.CorruptNext(testutil.Direction(rng.Intn(2)), 1+rng.Intn(3)) }},
	}
	for _, f := range faults {
		before, start := status(t, p.sub, sub).Counters.DecodeErrors, time.Now()
		f.apply()
		time.Sleep(time.Duration(250+rng.Intn(250)) * time.Millisecond) // at least one push is due
		proxy.DropAll()
		proxy.Heal()
		inSync(f.name)
		p.chk.waitGrowth(t, 10, p.readers...)
		d, took := status(t, p.sub, sub).Counters.DecodeErrors-before, time.Since(start)
		t.Logf("%s: %d failed pushes so far, %d decode errors, %v", f.name, fails.Load(), d, took)
		if d > 0 && took < 2*life {
			// The keys the publisher had carried the traffic.
			t.Errorf("%s: %d decode errors in %v", f.name, d, took)
		}
	}

	t.Log("no push until the key of the publisher has expired")
	proxy.SetRefuse(true)
	proxy.DropAll()
	if !chaoskit.Eventually(settle, func() bool {
		_, err := ring.CurrentKeys()
		return errors.Is(err, security.ErrKeyExpired)
	}) {
		t.Fatal("the key of the publisher does not expire")
	}
	if fails.Load() == 0 {
		t.Error("the KeyPusher reports no failed push")
	}
	sent := func() uint64 { return status(t, p.pub, group).Counters.NetworkMessagesSent }
	// A message under way when the key expired may still go out.
	last := sent()
	if !chaoskit.Eventually(settle, func() bool {
		n := sent()
		time.Sleep(50 * time.Millisecond)
		return sent() == n
	}) {
		t.Errorf("a publisher without a valid key sends: %d messages since", sent()-last)
	}
	proxy.Heal()
	inSync("after the outage")
	p.chk.waitGrowth(t, 10, p.readers...)
	for _, r := range p.readers {
		waitState(t, p.sub, compID(t, p.sub, pubsub.KindDataSetReader, r), ua.PubSubStateOperational)
	}
	p.stopChecking()
	p.chk.sink.Report(t)
}
