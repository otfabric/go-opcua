// SPDX-License-Identifier: MIT

package secure

import (
	"sync"
	"sync/atomic"
	"testing"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/chaoskit"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
)

// TestRegressionActivateSessionLost loses the connection with the
// ActivateSession request, or its response, that moves the session of a client
// to its new channel, on every policy: no subscription is recreated.
//
// Regression: the client took the lost request for the refusal of the server
// and created a new session, which it "shall only" if ActivateSession fails
// (OPC 10000-4 §6.7). It now activates the session again. The server refuses
// that when it has processed the first request, for the signature is that of
// the nonce the server has replaced (§5.7.3.1), and so does the client itself
// when the password travels in an EccEncryptedSecret, whose key is spent: the
// session is then replaced and its subscription transferred.
func TestRegressionActivateSessionLost(t *testing.T) {
	t.Parallel()
	e := newEnv(t, chaoskit.Seed(t))
	cleanup.Register(t, e.feed())

	var mu sync.Mutex
	var lose testutil.Direction
	var channel string // the SecureChannelId of the new channel
	var done bool
	var on atomic.Bool
	mangle := func(d testutil.Direction) func(m []byte) [][]byte {
		return func(m []byte) [][]byte {
			if !on.Load() {
				return [][]byte{m}
			}
			mu.Lock()
			defer mu.Unlock()
			switch {
			case string(m[:3]) == "OPN" && d == testutil.ServerToClient:
				channel = string(m[8:12])
			// A message of the connection before may be late.
			case string(m[:3]) == "MSG" && string(m[8:12]) == channel && !done && d == lose:
				done = true
				e.proxy.DropAll()
				return nil
			}
			return [][]byte{m}
		}
	}
	e.proxy.SetFrameMangle(testutil.ClientToServer, mangle(testutil.ClientToServer))
	e.proxy.SetFrameMangle(testutil.ServerToClient, mangle(testutil.ServerToClient))

	for _, pol := range selectedPolicies(t) {
		for name, d := range map[string]testutil.Direction{"request": testutil.ClientToServer, "response": testutil.ServerToClient} {
			t.Run(pol.name+"/"+name, func(t *testing.T) {
				rec := chaoskit.NewStateRecorder(pol.name, true)
				var recreated atomic.Int64
				c := e.connect(rec, pol, opcua.WithSubscriptionRecoveryHandler(func(ev opcua.SubscriptionRecoveryEvent) {
					if ev.Outcome == opcua.SubscriptionRecoveryRecreated {
						recreated.Add(1)
					}
				}))
				ctx, cancel := chaoskit.OpCtx()
				defer cancel()
				st, err := openStream(ctx, e, c, pol.name, 8, false, 0)
				if err != nil {
					t.Fatal(err)
				}
				awaitFresh(t, e, st)
				session := c.Session().SessionID().String()

				mu.Lock()
				lose, channel, done = d, "", false
				mu.Unlock()
				on.Store(true)
				e.proxy.DropAll()
				if !chaoskit.Eventually(chaoskit.SettleLimit, func() bool {
					return rec.Count(opcua.Connected) >= 2 && c.State() == opcua.Connected
				}) {
					t.Fatalf("not connected again: %v", rec.Snapshot())
				}
				on.Store(false)
				mu.Lock()
				if !done {
					t.Error("ActivateSession was not lost")
				}
				mu.Unlock()
				awaitFresh(t, e, st)
				kept := d == testutil.ClientToServer && pol.curve == ""
				if got := c.Session().SessionID().String() == session; got != kept {
					t.Errorf("session kept: %v, want %v", got, kept)
				}
				if n := recreated.Load(); n != 0 {
					t.Errorf("%d subscriptions recreated", n)
				}
				chaoskit.CloseClient(c, rec)
				st.close()
				st.report(t)
				rec.Check(t, true)
			})
		}
	}
}
