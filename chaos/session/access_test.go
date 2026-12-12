// SPDX-License-Identifier: MIT

package session

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/chaoskit"
	"github.com/otfabric/go-opcua/internal/testutil/conformkit"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

const accessNS = "urn:chaos:session:access"

// guarded is a server with a Variable that the role Operator may browse and
// read, and the user "operator", who has that role unless it was taken away.
// The values that were written while the users could not read the Variable
// are negative.
type guarded struct {
	srv  *server.Server
	url  string
	ns   *server.NodeNameSpace
	node *server.Node
}

func (g *guarded) write(v int64) {
	_ = g.ns.SetAttribute(g.node.ID(), ua.AttributeIDValue, server.DataValueFromValue(v))
}

func rolePermissions(role ua.WellKnownRole) []*ua.RolePermissionType {
	return []*ua.RolePermissionType{{RoleID: role.NodeID(), Permissions: ua.PermissionTypeBrowse | ua.PermissionTypeRead}}
}

// setRolePermissions gives the node RolePermissions for role alone.
func (g *guarded) setRolePermissions(role ua.WellKnownRole) error {
	return g.node.SetAttribute(ua.AttributeIDRolePermissions, &ua.DataValue{Value: ua.MustVariant([]*ua.ExtensionObject{
		ua.NewExtensionObject(rolePermissions(role)[0])})})
}

func (g *guarded) setDefaults(role ua.WellKnownRole) error {
	return g.srv.SetNamespaceDefaults(accessNS, server.NamespaceDefaults{RolePermissions: rolePermissions(role)})
}

var operatorRule = &ua.IdentityMappingRuleType{CriteriaType: ua.IdentityCriteriaTypeUserName, Criteria: "operator"}

// accessMechanisms are the ways the users lose and get back the right to read
// the Variable.
var accessMechanisms = map[string]struct {
	prepare, revoke, grant func(g *guarded) error
	options                []server.Option
}{
	"RolePermissions": {
		prepare: func(g *guarded) error { return g.setRolePermissions(ua.RoleOperator) },
		revoke:  func(g *guarded) error { return g.setRolePermissions(ua.RoleEngineer) },
		grant:   func(g *guarded) error { return g.setRolePermissions(ua.RoleOperator) },
		options: []server.Option{operatorMapper()},
	},
	"NamespaceDefaults": {
		prepare: func(g *guarded) error { return g.setDefaults(ua.RoleOperator) },
		revoke:  func(g *guarded) error { return g.setDefaults(ua.RoleEngineer) },
		grant:   func(g *guarded) error { return g.setDefaults(ua.RoleOperator) },
		options: []server.Option{operatorMapper()},
	},
	// The identity of the role of the managed RoleSet: the roles of the
	// sessions change, the permissions of the node do not (OPC 10000-18).
	"RoleIdentity": {
		prepare: func(g *guarded) error {
			if err := g.setRolePermissions(ua.RoleOperator); err != nil {
				return err
			}
			return g.srv.RoleSet().AddIdentity(ua.RoleOperator.NodeID(), operatorRule)
		},
		revoke: func(g *guarded) error {
			return g.srv.RoleSet().RemoveIdentity(ua.RoleOperator.NodeID(), operatorRule)
		},
		grant: func(g *guarded) error {
			return g.srv.RoleSet().AddIdentity(ua.RoleOperator.NodeID(), operatorRule)
		},
		options: []server.Option{server.WithRoleManagement(server.RoleManagement{})},
	},
}

func operatorMapper() server.Option {
	return server.WithRoleMapper(func(tok ua.IdentityToken) []*ua.NodeID {
		if u, ok := tok.(*ua.UserNameIdentityToken); ok && u.UserName == "operator" {
			return []*ua.NodeID{ua.RoleOperator.NodeID()}
		}
		return server.DefaultRoleMapper(tok)
	})
}

// accessClient reads, browses and subscribes to the Variable all the time.
type accessClient struct {
	c *opcua.Client

	mu     sync.Mutex
	last   int64 // the last value of the subscription
	denied int   // notifications of a refused access
	polls  int64 // rounds of Read and Browse
	refuse int64 // of these, the refused ones
}

// get returns the state under the lock.
func (a *accessClient) get() (last int64, denied int, polls, refused int64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.last, a.denied, a.polls, a.refuse
}

// poll reads the Variable and browses its folder once: the result of both is
// that of a session with the right or of one without.
func (a *accessClient) poll(g *guarded) error {
	ctx, cancel := chaoskit.OpCtx()
	defer cancel()
	resp, err := a.c.Read(ctx, &ua.ReadRequest{NodesToRead: []*ua.ReadValueID{{NodeID: g.node.ID(), AttributeID: ua.AttributeIDValue}}})
	if err != nil {
		return fmt.Errorf("read: %w", err)
	}
	dv := resp.Results[0]
	switch {
	case dv.Status == ua.StatusBadUserAccessDenied:
		if dv.Value != nil && dv.Value.Value() != nil {
			return fmt.Errorf("a refused read returns the value %v", dv.Value.Value())
		}
	case dv.Status != ua.StatusOK:
		return fmt.Errorf("read: %v", dv.Status)
	default:
		if v, _ := dv.Value.Value().(int64); v <= 0 {
			return fmt.Errorf("read %v, written while the session had no access", dv.Value.Value())
		}
	}
	// A Browse or a Reference whose decision a change of the Roles or the
	// permissions overtook is refused or left out, and not decided again:
	// the client browses again. The node everybody may browse is there by
	// the third time.
	open := false
	for i := range 3 {
		refs, err := a.c.BrowseAll(ctx, g.ns.Objects().ID())
		if errors.Is(err, ua.StatusBadUserAccessDenied) && i < 2 {
			continue
		}
		if err != nil {
			return fmt.Errorf("browse: %w", err)
		}
		for _, r := range refs {
			open = open || r.BrowseName.Name == "open"
		}
		if open {
			break
		}
	}
	if !open {
		return errors.New("browse: the node everybody may browse is missing")
	}
	a.mu.Lock()
	a.polls++
	if dv.Status != ua.StatusOK {
		a.refuse++
	}
	a.mu.Unlock()
	return nil
}

// consume checks the notifications until ch is closed or stop.
func (a *accessClient) consume(ch <-chan *opcua.PublishNotificationData, stop <-chan struct{}, sink *chaoskit.ErrSink) {
	for {
		var n *opcua.PublishNotificationData
		select {
		case n = <-ch:
		case <-stop:
			return
		}
		if n.Error != nil {
			sink.Addf("subscription: %v", n.Error)
			return
		}
		dc, ok := n.Value.(*ua.DataChangeNotification)
		if !ok {
			continue
		}
		for _, mi := range dc.MonitoredItems {
			a.mu.Lock()
			switch {
			case mi.Value.Status == ua.StatusBadUserAccessDenied:
				a.denied++
				if mi.Value.Value != nil && mi.Value.Value.Value() != nil {
					sink.Addf("a refused sample has the value %v", mi.Value.Value.Value())
				}
			case mi.Value.Status&0xC0000000 != 0:
				sink.Addf("subscription: %v", mi.Value.Status)
			default:
				v, _ := mi.Value.Value.Value().(int64)
				if v <= 0 {
					sink.Addf("notified of %v, written while the session had no access", mi.Value.Value.Value())
				} else if v < a.last {
					sink.Addf("notified of %d after %d", v, a.last)
				}
				a.last = v
			}
			a.mu.Unlock()
		}
	}
}

// TestAccessChangesWhileSubscribed takes the right to read a Variable from
// several sessions and gives it back, again and again, while they read it,
// browse its folder and have subscriptions on it. "If this Attribute is
// available for a Node, then Client access to the Node shall be limited to
// the Permissions" (OPC 10000-3 §5.2.9): the values written in between reach
// none of them, not in a message sent after the right is back either.
func TestAccessChangesWhileSubscribed(t *testing.T) {
	for name, m := range accessMechanisms {
		t.Run(name, func(t *testing.T) {
			g := &guarded{}
			g.srv, g.url = conformkit.NewServerPrepared(t, func(srv *server.Server) {
				g.ns = server.NewNodeNameSpace(srv, accessNS)
				root, err := srv.Namespace(0)
				require.NoError(t, err)
				root.Objects().AddRef(g.ns.Objects(), id.HasComponent, true)
				g.node = g.ns.AddNewVariableStringNode("guarded", int64(1))
				open := g.ns.AddNewVariableStringNode("open", int64(1))
				for _, n := range []*server.Node{g.node, open} {
					g.ns.Objects().AddRef(n, id.HasComponent, true)
				}
				for _, n := range []*server.Node{open, g.ns.Objects()} {
					require.NoError(t, n.SetAttribute(ua.AttributeIDRolePermissions, &ua.DataValue{Value: ua.MustVariant([]*ua.ExtensionObject{
						ua.NewExtensionObject(rolePermissions(ua.RoleAnonymous)[0])})}))
				}
			}, append(testutil.UserServer(), m.options...)...)
			require.NoError(t, m.prepare(g))

			wd := chaoskit.NewWatchdog(t)
			defer wd.Close()
			var sink chaoskit.ErrSink
			var wg sync.WaitGroup
			stop := make(chan struct{})
			ctx, cancel := chaoskit.OpCtx()
			defer cancel()
			clients := make([]*accessClient, 3)
			for i := range clients {
				a := &accessClient{c: conformkit.NewClient(t, g.url, testutil.AsUser("operator")...)}
				clients[i] = a
				ch := make(chan *opcua.PublishNotificationData, 16)
				sub, err := a.c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: 10 * time.Millisecond, LifetimeCount: 6000, MaxKeepAliveCount: 10}, ch)
				require.NoError(t, err)
				wg.Add(2)
				go func() { defer wg.Done(); a.consume(ch, stop, &sink) }()
				res, err := sub.Monitor(ctx, ua.TimestampsToReturnBoth, &ua.MonitoredItemCreateRequest{
					ItemToMonitor:       &ua.ReadValueID{NodeID: g.node.ID(), AttributeID: ua.AttributeIDValue, DataEncoding: &ua.QualifiedName{}},
					MonitoringMode:      ua.MonitoringModeReporting,
					RequestedParameters: &ua.MonitoringParameters{ClientHandle: 1, QueueSize: 100, DiscardOldest: true},
				})
				require.NoError(t, err)
				require.Equal(t, ua.StatusOK, res.Results[0].StatusCode)
				go func() {
					defer wg.Done()
					for {
						select {
						case <-stop:
							return
						default:
						}
						if err := wd.Do("poll", func() error { return a.poll(g) }); err != nil {
							sink.Addf("%v", err)
							return
						}
					}
				}()
			}
			// until waits for a state of every client.
			until := func(what string, cond func(a *accessClient) bool) {
				t.Helper()
				ok := chaoskit.Eventually(chaoskit.SettleLimit, func() bool {
					for _, a := range clients {
						if !cond(a) {
							return sink.Len() > 0
						}
					}
					return true
				})
				if !ok || sink.Len() > 0 {
					close(stop)
					wd.Wait("the clients", &wg)
					sink.Report(t)
					t.Fatalf("%s: %t", what, ok)
				}
			}

			var public, secret atomic.Int64
			public.Store(1)
			until("the first value", func(a *accessClient) bool { last, _, _, _ := a.get(); return last == 1 })
			const rounds = 12
			for r := range rounds {
				before := map[*accessClient][2]int64{}
				for _, a := range clients {
					_, denied, _, refused := a.get()
					before[a] = [2]int64{int64(denied), refused}
				}
				require.NoError(t, m.revoke(g))
				// Every item is told by a sample, and the reads that were
				// under way when the right was taken end.
				g.write(public.Add(1))
				until(fmt.Sprintf("round %d: refused", r), func(a *accessClient) bool {
					_, denied, _, refused := a.get()
					return int64(denied) > before[a][0] && refused >= before[a][1]+2
				})
				polls := map[*accessClient]int64{}
				for _, a := range clients {
					_, _, polls[a], _ = a.get()
				}
				for range 5 {
					g.write(secret.Add(-1))
				}
				until(fmt.Sprintf("round %d: polls without access", r), func(a *accessClient) bool {
					_, _, n, _ := a.get()
					return n >= polls[a]+2
				})
				g.write(public.Add(1))
				require.NoError(t, m.grant(g))
				want := public.Add(1)
				g.write(want)
				until(fmt.Sprintf("round %d: access again", r), func(a *accessClient) bool { last, _, _, _ := a.get(); return last == want })
			}
			close(stop)
			wd.Wait("the clients", &wg)
			sink.Report(t)
		})
	}
}
