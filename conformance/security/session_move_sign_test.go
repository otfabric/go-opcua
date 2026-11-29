// SPDX-License-Identifier: MIT

package security

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// TestSessionMove_AnonymousSign: an anonymous Session of a SecureChannel with
// mode Sign does not move to a new SecureChannel (OPC 10000-4 §5.7.3.1). A
// client that loses its connection gets a new Session, takes its Subscription
// over with TransferSubscriptions (§5.14.7.1 allows that for mode Sign) and
// misses no value. A user, the owner of an issued token among them, and an
// anonymous Session of mode SignAndEncrypt keep their Session.
func TestSessionMove_AnonymousSign(t *testing.T) {
	parallel(t)
	for _, tc := range []struct {
		name string
		mode ua.MessageSecurityMode
		auth ua.UserTokenType
		kept bool
	}{
		{"AnonymousSign", ua.MessageSecurityModeSign, ua.UserTokenTypeAnonymous, false},
		{"UserSign", ua.MessageSecurityModeSign, ua.UserTokenTypeUserName, true},
		{"IssuedTokenSign", ua.MessageSecurityModeSign, ua.UserTokenTypeIssuedToken, true},
		{"AnonymousSignAndEncrypt", ua.MessageSecurityModeSignAndEncrypt, ua.UserTokenTypeAnonymous, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parallel(t)
			f, url := secureServer(t,
				server.EnableAuthMode(ua.UserTokenTypeUserName),
				server.EnableAuthMode(ua.UserTokenTypeIssuedToken),
				server.WithUsernameValidator(userValidator),
				server.WithIssuedTokenValidator(func(*ua.IssuedIdentityToken) error { return nil }),
				server.WithIssuedTokenOwner(func(*ua.IssuedIdentityToken) string { return "alice" }),
			)
			ep := endpointFor(t, url, ua.SecurityPolicyURIBasic256Sha256, tc.mode)
			var port int
			_, err := fmt.Sscanf(url, "opc.tcp://localhost:%d", &port)
			require.NoError(t, err)
			proxy := testutil.NewChaosProxy(t, fmt.Sprintf("localhost:%d", port), 1)

			states := &stateRecorder{}
			var mu sync.Mutex
			var outcomes []opcua.SubscriptionRecoveryOutcome
			opts := append(secureClientOpts(t, ep, tc.auth),
				opcua.AutoReconnect(true),
				opcua.ReconnectInterval(50*time.Millisecond),
				opcua.WithConnStateHandler(states.Record),
				opcua.WithSubscriptionRecoveryHandler(func(ev opcua.SubscriptionRecoveryEvent) {
					mu.Lock()
					defer mu.Unlock()
					outcomes = append(outcomes, ev.Outcome)
				}),
			)
			switch tc.auth {
			case ua.UserTokenTypeUserName:
				opts = append(opts, opcua.AuthUsername("alice", "wonderland"))
			case ua.UserTokenTypeIssuedToken:
				opts = append(opts, opcua.AuthIssuedToken([]byte("token")))
			default:
			}
			c := newClient(t, proxy.EndpointURL(), opts...)
			session := c.Session().SessionID().String()

			ctx := context.Background()
			ch := make(chan *opcua.PublishNotificationData, 256)
			sub, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: fastInterval}, ch)
			require.NoError(t, err)
			_, err = sub.Monitor(ctx, ua.TimestampsToReturnBoth, &ua.MonitoredItemCreateRequest{
				ItemToMonitor:       &ua.ReadValueID{NodeID: f.Int32, AttributeID: ua.AttributeIDValue, DataEncoding: &ua.QualifiedName{}},
				MonitoringMode:      ua.MonitoringModeReporting,
				RequestedParameters: &ua.MonitoringParameters{ClientHandle: 1, QueueSize: 100, DiscardOldest: true},
			})
			require.NoError(t, err)
			awaitValue(t, ch, 1, int32(42))

			// The values written while the connection is away arrive too.
			proxy.SetRefuse(true)
			proxy.DropAll()
			eventually(t, func() bool { return states.Seen(opcua.Disconnected) || states.Seen(opcua.Reconnecting) }, "connection lost")
			writer := newClient(t, url, secureClientOpts(t, ep, ua.UserTokenTypeAnonymous)...)
			for v := int32(1); v <= 10; v++ {
				writeInt32(t, writer, f.Int32, v)
			}
			proxy.Heal()
			eventually(t, func() bool { return states.SeenAfter(opcua.Reconnecting, opcua.Connected) }, "connected again")
			for v := int32(1); v <= 10; v++ {
				awaitValue(t, ch, 1, v)
			}

			require.Equal(t, tc.kept, c.Session().SessionID().String() == session, "session kept")
			mu.Lock()
			defer mu.Unlock()
			for _, o := range outcomes {
				require.Contains(t, []opcua.SubscriptionRecoveryOutcome{
					opcua.SubscriptionRecoveryTransferred, opcua.SubscriptionRecoveryRepublished,
				}, o)
			}
		})
	}
}
