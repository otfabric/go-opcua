// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// blockingController is an AccessController that allows everything and,
// once armed, blocks the first check of the node held until released.
type blockingController struct {
	DefaultAccessController
	mu      sync.Mutex
	held    *ua.NodeID
	entered chan struct{}
	release chan struct{}
}

func (c *blockingController) arm(n *ua.NodeID) {
	c.mu.Lock()
	c.held, c.entered, c.release = n, make(chan struct{}), make(chan struct{})
	c.mu.Unlock()
}

func (c *blockingController) check(n *ua.NodeID) {
	c.mu.Lock()
	hit := c.held != nil && c.held.Equal(n)
	entered, release := c.entered, c.release
	if hit {
		c.held = nil
	}
	c.mu.Unlock()
	if hit {
		close(entered)
		<-release
	}
}

func (c *blockingController) CheckWrite(_ context.Context, _ *Session, n *ua.NodeID) ua.StatusCode {
	c.check(n)
	return ua.StatusOK
}

func (c *blockingController) CheckBrowse(_ context.Context, _ *Session, n *ua.NodeID) ua.StatusCode {
	c.check(n)
	return ua.StatusOK
}

// TestAccessControllerOutsideServiceLock: an AccessController that blocks in a
// Write, a Browse or an AddNodes of one session holds up only that session:
// another session reads, writes and browses meanwhile.
func TestAccessControllerOutsideServiceLock(t *testing.T) {
	t.Parallel()
	ac := &blockingController{}
	ss := newSessionsServer(t, WithAccessController(ac), EnableNodeManagement())
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	slow, other := ss.connect(t, ctx), ss.connect(t, ctx)
	ns := ss.probe.Namespace()
	target := ua.NewStringNodeID(ns, "held")
	v := NewVariableNode(target, "held", int32(0))
	require.NoError(t, v.SetAttribute(ua.AttributeIDAccessLevel, DataValueFromValue(byte(3))))
	ss.obj.ns.AddNode(v)
	ss.obj.AddRef(v, RefType(id.HasComponent), true)

	for _, tc := range []struct {
		name string
		op   func() error
	}{
		{"Write", func() error {
			_, err := slow.Write(ctx, &ua.WriteRequest{NodesToWrite: []*ua.WriteValue{{NodeID: target, AttributeID: ua.AttributeIDValue,
				Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(int32(1))}}}})
			return err
		}},
		{"Browse", func() error {
			_, err := slow.Browse(ctx, &ua.BrowseRequest{NodesToBrowse: []*ua.BrowseDescription{{NodeID: target,
				BrowseDirection: ua.BrowseDirectionForward, ResultMask: uint32(ua.BrowseResultMaskAll)}}})
			return err
		}},
		{"AddNodes", func() error {
			_, err := slow.AddNodes(ctx, &ua.AddNodesRequest{NodesToAdd: []*ua.AddNodesItem{{
				ParentNodeID: ua.NewExpandedNodeID(target, "", 0), ReferenceTypeID: ua.NewNumericNodeID(0, id.HasComponent),
				RequestedNewNodeID: ua.NewExpandedNodeID(ua.NewStringNodeID(ns, "added"), "", 0),
				BrowseName:         &ua.QualifiedName{NamespaceIndex: ns, Name: "added"}, NodeClass: ua.NodeClassObject,
				NodeAttributes: ua.NewExtensionObject(nil), TypeDefinition: ua.NewExpandedNodeID(ua.NewNumericNodeID(0, id.BaseObjectType), "", 0)}}})
			return err
		}},
	} {
		ac.arm(target)
		done := make(chan error, 1)
		go func() { done <- tc.op() }()
		select {
		case <-ac.entered:
		case <-ctx.Done():
			t.Fatalf("%s: the AccessController was not asked", tc.name)
		}

		// The other session is served while the decision blocks.
		_, err := other.ReadValue(ctx, ss.probe)
		require.NoError(t, err, tc.name)
		_, err = other.Browse(ctx, &ua.BrowseRequest{NodesToBrowse: []*ua.BrowseDescription{{NodeID: ss.obj.ID(),
			BrowseDirection: ua.BrowseDirectionForward, ResultMask: uint32(ua.BrowseResultMaskAll)}}})
		require.NoError(t, err, tc.name)
		res, err := other.Write(ctx, &ua.WriteRequest{NodesToWrite: []*ua.WriteValue{{NodeID: target, AttributeID: ua.AttributeIDValue,
			Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(int32(2))}}}})
		require.NoError(t, err, tc.name)
		require.Equal(t, ua.StatusOK, res.Results[0], tc.name)

		close(ac.release)
		require.NoError(t, <-done, tc.name)
	}
}

// blockingGuard is a Guard that allows everything and, once armed, blocks
// the first check of the node held until released.
type blockingGuard struct{ blockingController }

func (g *blockingGuard) CheckWrite(_ context.Context, _ *Session, n *ua.NodeID) ua.StatusCode {
	g.check(n)
	return ua.StatusOK
}

func (g *blockingGuard) CheckCall(_ context.Context, _ *Session, _, m *ua.NodeID) ua.StatusCode {
	g.check(m)
	return ua.StatusOK
}

// TestGuardOutsideServiceLock: with the DefaultAccessController, a Guard that
// blocks in a Write or a Call of one session holds up only that session.
func TestGuardOutsideServiceLock(t *testing.T) {
	t.Parallel()
	g := &blockingGuard{}
	ss := newSessionsServer(t)
	ss.srv.AddGuard(g)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	slow, other := ss.connect(t, ctx), ss.connect(t, ctx)
	ns := ss.probe.Namespace()
	target := ua.NewStringNodeID(ns, "guarded")
	v := NewVariableNode(target, "guarded", int32(0))
	require.NoError(t, v.SetAttribute(ua.AttributeIDAccessLevel, DataValueFromValue(byte(3))))
	ss.obj.ns.AddNode(v)
	ss.obj.AddRef(v, RefType(id.HasComponent), true)
	quick := ua.NewStringNodeID(ns, "quick")
	ss.srv.RegisterMethod(ss.obj.ID(), quick, func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		return nil, ua.StatusOK
	})
	method := NewFolderNode(quick, "quick")
	method.SetNodeClass(ua.NodeClassMethod)
	ss.obj.ns.AddNode(method)
	ss.obj.AddRef(method, RefType(id.HasComponent), true)

	for _, tc := range []struct {
		name string
		held *ua.NodeID
		op   func() error
	}{
		{"Write", target, func() error {
			_, err := slow.Write(ctx, &ua.WriteRequest{NodesToWrite: []*ua.WriteValue{{NodeID: target, AttributeID: ua.AttributeIDValue,
				Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(int32(1))}}}})
			return err
		}},
		{"Call", quick, func() error {
			_, err := slow.Call(ctx, &ua.CallMethodRequest{ObjectID: ss.obj.ID(), MethodID: quick})
			return err
		}},
	} {
		g.arm(tc.held)
		done := make(chan error, 1)
		go func() { done <- tc.op() }()
		select {
		case <-g.entered:
		case <-ctx.Done():
			t.Fatalf("%s: the Guard was not asked", tc.name)
		}
		_, err := other.ReadValue(ctx, ss.probe)
		require.NoError(t, err, tc.name)
		_, err = other.Browse(ctx, &ua.BrowseRequest{NodesToBrowse: []*ua.BrowseDescription{{NodeID: ss.obj.ID(),
			BrowseDirection: ua.BrowseDirectionForward, ResultMask: uint32(ua.BrowseResultMaskAll)}}})
		require.NoError(t, err, tc.name)
		close(g.release)
		require.NoError(t, <-done, tc.name)
	}
}
