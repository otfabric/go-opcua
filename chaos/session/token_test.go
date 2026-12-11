// SPDX-License-Identifier: MIT

package session

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/callback"
	"github.com/otfabric/go-opcua/internal/testhook"
	"github.com/otfabric/go-opcua/internal/testutil/chaoskit"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/conformkit"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// usersOnly denies Reads to the anonymous user.
type usersOnly struct{ server.DefaultAccessController }

func (usersOnly) CheckRead(_ context.Context, sess *server.Session, _ *ua.NodeID) ua.StatusCode {
	if sess != nil {
		if _, ok := sess.Identity().(*ua.AnonymousIdentityToken); ok {
			return ua.StatusBadUserAccessDenied
		}
	}
	return ua.StatusOK
}

// tokenServer is a server for issued tokens with a Method that blocks. The
// token of an activation expires soon if short is set.
type tokenServer struct {
	srv   *server.Server
	url   string
	ns    *server.NodeNameSpace
	value *server.Node
	logs  conformkit.LogCounter
	short atomic.Bool

	entered chan struct{}
	release chan struct{}
}

func newTokenServer(t *testing.T, anonymous bool) *tokenServer {
	t.Helper()
	s := &tokenServer{entered: make(chan struct{}, 8), release: make(chan struct{})}
	opts := []server.Option{
		server.EndPoint("localhost", 0),
		server.InsecureNoSecurity(),
		server.EnableAuthMode(ua.UserTokenTypeIssuedToken),
		server.AllowUsernameOnNone(),
		server.WithIssuedTokenValidator(func(*ua.IssuedIdentityToken) error { return nil }),
		server.WithIssuedTokenOwner(func(*ua.IssuedIdentityToken) string { return "alice" }),
		server.WithIssuedTokenExpiry(func(*ua.IssuedIdentityToken) time.Time {
			if s.short.Load() {
				return time.Now().Add(300 * time.Millisecond)
			}
			return time.Now().Add(time.Hour)
		}),
		server.WithAccessController(usersOnly{}),
		server.SetLogger(slog.New(callback.SyncHandler{Handler: &s.logs})),
	}
	if anonymous {
		opts = append(opts, server.EnableAuthMode(ua.UserTokenTypeAnonymous))
	}
	var err error
	s.srv, err = server.New(opts...)
	require.NoError(t, err)
	s.ns = server.NewNodeNameSpace(s.srv, "urn:chaos:session:token")
	s.value = s.ns.AddNewVariableStringNode("value", int64(1))
	block := server.NewFolderNode(ua.NewStringNodeID(s.ns.ID(), "block"), "block")
	block.SetNodeClass(ua.NodeClassMethod)
	s.ns.AddNode(block)
	s.ns.Objects().AddRef(block, id.HasComponent, true)
	s.srv.RegisterMethod(s.ns.Objects().ID(), block.ID(), func(ctx context.Context, _, _ *ua.NodeID, _ []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		s.entered <- struct{}{}
		select {
		case <-s.release:
		case <-ctx.Done():
		}
		return nil, ua.StatusOK
	})
	require.NoError(t, s.srv.Start(context.Background()))
	cleanup.Register(t, func() { _ = s.srv.Close() })
	s.url = fmt.Sprintf("opc.tcp://localhost:%d", s.srv.Port())
	return s
}

func (s *tokenServer) write(v int64) {
	_ = s.ns.SetAttribute(s.value.ID(), ua.AttributeIDValue, server.DataValueFromValue(v))
}

func (s *tokenServer) dial(t *testing.T, opts ...opcua.Option) *opcua.Client {
	t.Helper()
	ctx, cancel := chaoskit.OpCtx()
	defer cancel()
	eps, err := opcua.GetEndpoints(ctx, s.url)
	require.NoError(t, err)
	var n atomic.Int64
	return conformkit.NewClient(t, s.url, append([]opcua.Option{
		opcua.SecurityFromEndpoint(eps[0], ua.UserTokenTypeIssuedToken),
		opcua.AuthIssuedTokenSource(func(context.Context) ([]byte, time.Time, error) {
			return fmt.Appendf(nil, "token-%d", n.Add(1)), time.Time{}, nil
		}),
	}, opts...)...)
}

// expireDuringCall gives the session of c a token that expires soon, blocks
// it with a Method and waits until the server logs expired. queue sends
// further requests of the session, which wait for the Method; it returns how
// many.
func (s *tokenServer) expireDuringCall(t *testing.T, c *opcua.Client, expired string, queue func() int) (call <-chan error) {
	t.Helper()
	ctx, cancel := chaoskit.OpCtx()
	defer cancel()
	s.short.Store(true)
	require.NoError(t, c.ActivateSession(ctx, c.Session()))
	s.short.Store(false)
	done := make(chan error, 1)
	go func() {
		ctx, cancel := chaoskit.OpCtx()
		defer cancel()
		res, err := c.CallMethod(ctx, s.ns.Objects().ID(), ua.NewStringNodeID(s.ns.ID(), "block"))
		if err == nil && res.StatusCode != ua.StatusOK {
			err = res.StatusCode
		}
		done <- err
	}()
	select {
	case <-s.entered:
	case <-ctx.Done():
		t.Fatal("the Method is not called")
	}
	want := int64(1 + queue())
	require.True(t, chaoskit.Eventually(chaoskit.SettleLimit, func() bool { return testhook.ServerRequestsOf(s.srv) >= want }), "the requests wait")
	require.True(t, chaoskit.Eventually(chaoskit.SettleLimit, func() bool { return s.logs.Count(expired) == 1 }), expired)
	return done
}

// itemValues collects the values and statuses of a monitored item.
type itemValues struct {
	mu     sync.Mutex
	values []int64
	denied int
}

func (v *itemValues) has(want int64) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.values) > 0 && v.values[len(v.values)-1] == want
}

func (v *itemValues) wasDenied() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.denied > 0
}

// monitor subscribes c to the Variable of s. The consumer ends with the test.
func (s *tokenServer) monitor(t *testing.T, c *opcua.Client) *itemValues {
	t.Helper()
	ctx, cancel := chaoskit.OpCtx()
	defer cancel()
	v := &itemValues{}
	ch := make(chan *opcua.PublishNotificationData, 16)
	sub, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: 10 * time.Millisecond, LifetimeCount: 6000, MaxKeepAliveCount: 10}, ch)
	require.NoError(t, err)
	stop, done := make(chan struct{}), make(chan struct{})
	cleanup.Register(t, func() { close(stop); <-done })
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			case n := <-ch:
				dc, ok := n.Value.(*ua.DataChangeNotification)
				if !ok {
					continue
				}
				v.mu.Lock()
				for _, mi := range dc.MonitoredItems {
					if mi.Value.Status == ua.StatusBadUserAccessDenied {
						v.denied++
					} else if x, ok := mi.Value.Value.Value().(int64); ok {
						v.values = append(v.values, x)
					}
				}
				v.mu.Unlock()
			}
		}
	}()
	res, err := sub.Monitor(ctx, ua.TimestampsToReturnBoth, opcua.NewMonitoredItemCreateRequestWithDefaults(s.value.ID(), ua.AttributeIDValue, 1))
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, res.Results[0].StatusCode)
	require.True(t, chaoskit.Eventually(chaoskit.SettleLimit, func() bool { return v.has(1) }), "the first value")
	return v
}

// TestTokenExpiresDuringCall: "a Server shall invalidate the credentials of
// the Session within a configurable time after the token expires. The Session
// shall stay valid with the Anonymous Role" (OPC 10000-4 §7.40.6), also while
// the session is busy with a Method: the requests that wait for it are served
// to the anonymous user, unless one of them is the ActivateSession with a new
// token.
func TestTokenExpiresDuringCall(t *testing.T) {
	const expired = "the user identity token of a session expired: the session is anonymous now"
	read := func(c *opcua.Client, s *tokenServer) ua.StatusCode {
		ctx, cancel := chaoskit.OpCtx()
		defer cancel()
		dv, err := c.ReadValue(ctx, s.value.ID())
		if err != nil {
			t.Error(err)
			return ua.StatusBadUnexpectedError
		}
		return dv.Status
	}
	t.Run("Read", func(t *testing.T) {
		t.Parallel()
		s := newTokenServer(t, true)
		c := s.dial(t)
		v := s.monitor(t, c)
		session := c.Session()
		result := make(chan ua.StatusCode, 1)
		call := s.expireDuringCall(t, c, expired, func() int {
			go func() { result <- read(c, s) }()
			return 1
		})
		s.write(-1)
		select {
		case st := <-result:
			t.Fatalf("a request of the session overtook the Method: %v", st)
		default:
		}
		close(s.release)
		require.NoError(t, <-call)
		require.Equal(t, ua.StatusBadUserAccessDenied, <-result, "the request that waited is one of the anonymous user")
		// The subscription has lost the right as well.
		require.True(t, chaoskit.Eventually(chaoskit.SettleLimit, v.wasDenied), "the item reports that it is denied")

		s.write(2)
		ctx, cancel := chaoskit.OpCtx()
		defer cancel()
		require.NoError(t, c.ActivateSession(ctx, session))
		require.Equal(t, ua.StatusOK, read(c, s))
		s.write(3)
		require.True(t, chaoskit.Eventually(chaoskit.SettleLimit, func() bool { return v.has(3) }), "the item reports again")
		v.mu.Lock()
		defer v.mu.Unlock()
		require.NotContains(t, v.values, int64(-1), "a value written while the session was anonymous")
		require.Same(t, session, c.Session())
	})
	t.Run("ActivateSession", func(t *testing.T) {
		t.Parallel()
		s := newTokenServer(t, true)
		c := s.dial(t)
		v := s.monitor(t, c)
		session := c.Session()
		activated := make(chan error, 1)
		call := s.expireDuringCall(t, c, expired, func() int {
			go func() {
				ctx, cancel := chaoskit.OpCtx()
				defer cancel()
				activated <- c.ActivateSession(ctx, session)
			}()
			return 1
		})
		close(s.release)
		require.NoError(t, <-call)
		require.NoError(t, <-activated)
		require.Equal(t, ua.StatusOK, read(c, s), "the new token counts")
		s.write(2)
		require.True(t, chaoskit.Eventually(chaoskit.SettleLimit, func() bool { return v.has(2) }), "the item reports again")
		require.Same(t, session, c.Session())
		require.Equal(t, 1, s.logs.Count(expired))
	})
	// "If the Server does not allow anonymous users, it should close the
	// Session": the client has a new one, with a new token, and its
	// subscription, which the server kept for its user.
	t.Run("Closed", func(t *testing.T) {
		t.Parallel()
		s := newTokenServer(t, false)
		c := s.dial(t, opcua.AutoReconnect(true), opcua.ReconnectInterval(20*time.Millisecond))
		v := s.monitor(t, c)
		session := c.Session()
		call := s.expireDuringCall(t, c, "the user identity token of a session expired: the session is closed", func() int { return 0 })
		s.write(2)
		close(s.release)
		// The answer of the Method the session was closed under is sent on
		// the channel, or lost with it when the client replaces it.
		if err := <-call; err != nil && !chaoskit.IsConnectionError(err) {
			t.Errorf("the call: %v", err)
		}
		require.True(t, chaoskit.Eventually(chaoskit.SettleLimit, func() bool {
			return c.State() == opcua.Connected && c.Session() != nil && c.Session() != session
		}), "the client has a new session")
		require.Equal(t, ua.StatusOK, read(c, s))
		require.True(t, chaoskit.Eventually(chaoskit.SettleLimit, func() bool { return v.has(2) }), "the value written meanwhile")
		s.write(3)
		require.True(t, chaoskit.Eventually(chaoskit.SettleLimit, func() bool { return v.has(3) }), "the subscription goes on")
		require.True(t, chaoskit.Eventually(chaoskit.SettleLimit, func() bool {
			r := testhook.ServerResourcesOf(s.srv)
			return r.Sessions == 1 && r.Subscriptions == 1 && r.MonitoredItems == 1
		}), "nothing is left of the closed session")
	})
}
