// SPDX-License-Identifier: MIT

package fxserver_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil/fxtest"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
	"github.com/otfabric/go-opcua/uafx/fxserver"
	"github.com/otfabric/go-opcua/uafx/fxstore"
)

// closeRights decides about the PubSub Methods of the sessions of a test.
type closeRights struct {
	admin fxtest.ConnectionAdmin
	plain atomic.Bool // sessions activated now have no ConfigureAdmin
	mu    sync.Mutex
	deny  []string // the Methods the PubSubAuthorizer refuses
	asked []string
	each  func(method string)
}

func (r *closeRights) refuse(methods ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.deny, r.asked, r.each = methods, nil, nil
}

func (r *closeRights) options() []server.Option {
	return []server.Option{
		server.WithPubSubAuthorizer(func(_ context.Context, _ *server.MethodCaller, method string) ua.StatusCode {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.asked = append(r.asked, method)
			if r.each != nil {
				r.each(method)
			}
			if slices.Contains(r.deny, method) || slices.Contains(r.deny, "*") {
				return ua.StatusBadUserAccessDenied
			}
			return ua.StatusOK
		}),
		server.WithRoleMapper(func(tok ua.IdentityToken) []*ua.NodeID {
			roles := r.admin.Roles(server.DefaultRoleMapper(tok))
			if !r.plain.Load() {
				roles = append(roles, fxserver.ConfigureAdmin())
			}
			return roles
		}),
	}
}

func (f *fx) closeAs(t *testing.T, c *opcua.Client, remove bool, eps ...*ua.NodeID) (ua.StatusCode, []ua.StatusCode) {
	t.Helper()
	sc, results, err := uafx.CloseConnections(context.Background(), c, f.id(ctlID), eps, remove)
	require.NoError(t, err)
	return sc, results
}

// state is what a refused CloseConnections of ep must not change.
func (f *fx) state(t *testing.T, ep *ua.NodeID) map[string]any {
	t.Helper()
	cfg, err := ua.Encode(f.srv.PubSub().Configuration())
	require.NoError(t, err)
	st, ok := f.conns.Status(ep)
	enabled := map[string]bool{}
	for _, c := range f.srv.PubSub().Components() {
		enabled[c.Kind.String()+"/"+c.Name] = c.Enabled
	}
	rel := f.srv.Node(f.child(t, ep, "RelatedEndpoint")).Value()
	return map[string]any{"configuration": cfg, "status": st, "ok": ok, "components": enabled,
		"endpoints": len(f.conns.Endpoints()), "records": f.conns.Persistence().Records, "related": rel.Value.Value()}
}

// TestCloseRights: CloseConnections disables and removes the components that its caller
// may disable and remove with the Methods of OPC 10000-14 §9.1; a refused one changes
// nothing, of the runtime, the store and the endpoint.
func TestCloseRights(t *testing.T) {
	t.Parallel()
	for name, persistent := range map[string]bool{"persistent": true, "not persistent": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := &closeRights{}
			f := newFXAdmin(t, &r.admin, fxtest.PrepareConnections, fxserver.ConnectionOptions{Store: &fxstore.MemoryStore{}}, r.options()...)
			r.plain.Store(true)
			plain := f.client(t, "urn:test:plain")
			r.plain.Store(false)
			admin := f.client(t, "urn:test:admin")
			var ep *ua.NodeID
			if persistent {
				ep = f.persistent(t, "P")
			} else {
				ep = f.operational(t, "P", -1)
			}
			before := f.state(t, ep)
			refused := func(c *opcua.Client, remove bool, why string) {
				t.Helper()
				sc, res := f.closeAs(t, c, remove, ep)
				require.Equal(t, ua.StatusUncertain, sc, why)
				require.Equal(t, []ua.StatusCode{ua.StatusBadUserAccessDenied}, res, why)
				require.Equal(t, before, f.state(t, ep), why)
			}
			for _, remove := range []bool{false, true} {
				refused(plain, remove, "no ConfigureAdmin")
				r.refuse("Disable")
				refused(admin, remove, "the Authorizer refuses Disable")
				r.refuse()
			}
			for _, m := range []string{"RemoveDataSetReader", "RemoveDataSetWriter", "RemoveGroup", "RemoveConnection", "RemovePublishedDataSet"} {
				r.refuse(m)
				refused(admin, true, m)
				r.mu.Lock()
				require.Contains(t, r.asked, m)
				r.mu.Unlock()
			}
			// The native RolePermissions of one of the components.
			r.refuse()
			n, ok := f.srv.PubSubNodeID(f.lookup(t, pubsub.KindDataSetWriter, pubConn, wgName, writerName))
			require.True(t, ok)
			status := f.srv.Node(f.child(t, n, "Status"))
			require.NoError(t, status.SetAttribute(ua.AttributeIDRolePermissions, &ua.DataValue{Value: ua.MustVariant([]*ua.ExtensionObject{
				ua.NewExtensionObject(&ua.RolePermissionType{RoleID: ua.RoleSecurityAdmin.NodeID(), Permissions: ua.PermissionTypeCall | ua.PermissionTypeBrowse})})}))
			refused(admin, false, "the RolePermissions of the Status of the writer")
			require.NoError(t, status.SetAttribute(ua.AttributeIDRolePermissions, &ua.DataValue{Value: ua.MustVariant([]*ua.ExtensionObject{
				ua.NewExtensionObject(&ua.RolePermissionType{RoleID: ua.RoleAuthenticatedUser.NodeID(), Permissions: ua.PermissionTypeCall | ua.PermissionTypeBrowse}),
				ua.NewExtensionObject(&ua.RolePermissionType{RoleID: ua.RoleAnonymous.NodeID(), Permissions: ua.PermissionTypeCall | ua.PermissionTypeBrowse})})}))

			sc, res := f.closeAs(t, admin, false, ep)
			require.Equal(t, ua.StatusOK, sc, "%v", res)
			// Disable needs no Remove right, and what is disabled needs Disable still.
			r.refuse("RemoveDataSetReader")
			sc, res = f.closeAs(t, admin, false, ep)
			require.Equal(t, ua.StatusOK, sc, "%v", res)
			r.refuse()
			sc, res = f.closeAs(t, admin, true, ep)
			require.Equal(t, ua.StatusOK, sc, "%v", res)
			require.Nil(t, f.endpointNamed("P"))
			require.Empty(t, f.srv.PubSub().Configuration().Connections)
			require.Zero(t, f.conns.Persistence().Records)
		})
	}
}

// TestCloseRightsOfSeveral: the checks of all endpoints of a call come before the first
// change, whichever comes first; a refused one does not hold back the others. A
// component that another endpoint keeps enabled needs no right.
func TestCloseRightsOfSeveral(t *testing.T) {
	t.Parallel()
	for name, first := range map[string]int{"the refused one first": 0, "the refused one last": 1} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := &closeRights{}
			f := newFXAdmin(t, &r.admin, fxtest.PrepareConnections, fxserver.ConnectionOptions{}, r.options()...)
			r.plain.Store(true)
			plain := f.client(t, "urn:test:plain")
			r.plain.Store(false)
			ep, ep2 := f.sharedPair(t, [2]bool{}) // ep has the reader
			eps := []*ua.NodeID{ep, ep2}
			if first == 1 {
				eps = []*ua.NodeID{ep2, ep}
			}

			// The writer stays enabled for ep: nothing to disable for ep2.
			sc, res := f.closeAs(t, plain, false, ep2)
			require.Equal(t, ua.StatusOK, sc, "%v", res)
			_, on := f.writerState(t)
			require.True(t, on)
			// Both at once: it would be disabled.
			sc, res = f.closeAs(t, plain, false, eps...)
			require.Equal(t, ua.StatusUncertain, sc)
			require.Equal(t, []ua.StatusCode{ua.StatusBadUserAccessDenied, ua.StatusBadUserAccessDenied}, res)
			_, on = f.writerState(t)
			require.True(t, on)

			r.refuse("RemoveDataSetReader")
			r.mu.Lock()
			r.each = func(string) {
				if f.endpointNamed("Pub2") == nil {
					r.deny = append(r.deny, "*") // asked after a change
				}
			}
			r.mu.Unlock()
			want := []ua.StatusCode{ua.StatusBadUserAccessDenied, ua.StatusOK}
			if first == 1 {
				slices.Reverse(want)
			}
			sc, res = f.closeAs(t, f.c, true, eps...)
			require.Equal(t, ua.StatusUncertain, sc)
			require.Equal(t, want, res)
			require.NotNil(t, f.endpointNamed("Pub"))
			require.Nil(t, f.endpointNamed("Pub2"))
			exists, on := f.writerState(t)
			require.True(t, exists)
			require.True(t, on)
			f.waitStatus(t, ep, uafx.ConnectionEndpointOperational)

			// The same endpoint twice.
			r.refuse()
			sc, res = f.closeAs(t, f.c, true, ep, ep)
			require.Equal(t, ua.StatusUncertain, sc)
			require.Equal(t, []ua.StatusCode{ua.StatusOK, ua.StatusBadNodeIDUnknown}, res)
		})
	}
}

// TestCloseRightsControl: the ControlAuthorizer is asked as before, and a refusal of the
// PubSub rights releases no ControlGroup.
func TestCloseRightsControl(t *testing.T) {
	t.Parallel()
	r := &closeRights{}
	f := newFXAdmin(t, &r.admin, fxtest.PrepareControlGroups,
		fxserver.ConnectionOptions{ControlAuthorizer: func(context.Context, fxserver.ControlRequest) ua.StatusCode { return ua.StatusOK }}, r.options()...)
	res := f.establish(t, f.controlRequest("C"))
	require.Equal(t, ua.StatusOK, res.Status, "%+v", res.ConnectionEndpointConfigurationResults)
	ep := res.ConnectionEndpointConfigurationResults[0].ConnectionEndpointID
	f.waitStatus(t, ep, uafx.ConnectionEndpointOperational)
	before := f.state(t, ep)
	require.Equal(t, true, f.value(t, controlID+isControlled))
	r.refuse("Disable")
	sc, results := f.closeAs(t, f.c, true, ep)
	require.Equal(t, ua.StatusUncertain, sc)
	require.Equal(t, []ua.StatusCode{ua.StatusBadUserAccessDenied}, results)
	require.Equal(t, before, f.state(t, ep))
	require.Equal(t, true, f.value(t, controlID+isControlled))
	r.refuse()
	sc, results = f.closeAs(t, f.c, true, ep)
	require.Equal(t, ua.StatusOK, sc, "%v", results)
	require.Equal(t, false, f.value(t, controlID+isControlled))
}

// TestCloseRightsOfTheServer: what the server closes itself has no caller and needs no
// rights: an endpoint whose CleanupTimeout expired, an aborted call, and a removal it
// completes after a restart.
func TestCloseRightsOfTheServer(t *testing.T) {
	t.Parallel()
	t.Run("CleanupTimeout", func(t *testing.T) {
		t.Parallel()
		r := &closeRights{}
		f := newFXAdmin(t, &r.admin, fxtest.PrepareConnections, fxserver.ConnectionOptions{}, r.options()...)
		ep := f.operational(t, "P", 0)
		r.refuse("*")
		c, ok := f.srv.PubSub().Lookup(pubsub.KindConnection, pubsub.Root, subConn)
		require.True(t, ok)
		require.NoError(t, f.srv.PubSub().Disable(c))
		require.Eventually(t, func() bool { return f.srv.Node(ep) == nil }, 20*time.Second, 5*time.Millisecond)
		require.Empty(t, f.srv.PubSub().Configuration().Connections)
	})
	t.Run("abort", func(t *testing.T) {
		t.Parallel()
		for _, persistent := range []bool{false, true} {
			r := &closeRights{}
			f := newFXAdmin(t, &r.admin, fxtest.PrepareConnections, fxserver.ConnectionOptions{Store: &fxstore.MemoryStore{}}, r.options()...)
			req := f.fullRequest("P")
			req.ConnectionEndpointConfigurations[0].ConnectionEndpoint.Parameter.IsPersistent = persistent
			before := pubsubIDs(f)
			r.refuse("Enable", "Disable", "RemoveDataSetReader", "RemoveDataSetWriter", "RemoveGroup", "RemoveConnection", "RemovePublishedDataSet")
			res := f.establish(t, req)
			require.Equal(t, ua.StatusUncertain, res.Status)
			require.Equal(t, ua.StatusBadUserAccessDenied, res.ConnectionEndpointConfigurationResults[0].EnableCommunicationResult)
			require.Equal(t, before, pubsubIDs(f), "undone")
			require.Nil(t, f.endpointNamed("P"))
			require.Zero(t, f.conns.Persistence().Records)
		}
	})
	t.Run("restart", func(t *testing.T) {
		t.Parallel()
		r := &closeRights{}
		opts := fxserver.ConnectionOptions{Store: &fxstore.MemoryStore{}}
		f := newFXAdmin(t, &r.admin, fxtest.PrepareConnections, opts, r.options()...)
		ep := f.persistent(t, "P")
		fxserver.SetPubSubOps(f.conns, nil, func(pubsub.ComponentID) error { return errors.New("injected") }, nil)
		sc, _ := f.closeAs(t, f.c, true, ep)
		require.Equal(t, ua.StatusUncertain, sc)
		require.NotNil(t, f.srv.Node(ep), "the removal is intended and not complete")
		f.stop(t)
		r.refuse("*")
		f = newFXAdmin(t, &r.admin, fxtest.PrepareConnections, opts, r.options()...)
		require.Nil(t, f.srv.Node(ep))
		require.Zero(t, f.conns.Persistence().Records)
		require.Empty(t, f.srv.PubSub().Configuration().Connections)
	})
}
