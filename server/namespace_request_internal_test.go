// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// probedSpace is a NameSpace of the application that records the methods
// called while the lock of the request was held.
type probedSpace struct {
	*NodeNameSpace
	srv    *Server
	mu     sync.Mutex
	called map[string]bool // the method, and whether the lock was held
	// during, if set, is called by each call with the method; onNode by
	// each call of Node with the NodeId.
	during func(method string)
	onNode func(id *ua.NodeID)
}

func (p *probedSpace) probe(method string) {
	free := p.srv.serviceMu.TryLock()
	if free {
		p.srv.serviceMu.Unlock()
	}
	p.mu.Lock()
	p.called[method] = p.called[method] || !free
	during := p.during
	p.mu.Unlock()
	if during != nil {
		during(method)
	}
}

func (p *probedSpace) Name() string { p.probe("Name"); return p.NodeNameSpace.Name() }
func (p *probedSpace) AddNode(n *Node) *Node {
	p.probe("AddNode")
	return p.NodeNameSpace.AddNode(n)
}
func (p *probedSpace) DeleteNode(id *ua.NodeID) ua.StatusCode {
	p.probe("DeleteNode")
	return p.NodeNameSpace.DeleteNode(id)
}
func (p *probedSpace) Node(id *ua.NodeID) *Node {
	p.probe("Node")
	if p.onNode != nil {
		p.onNode(id)
	}
	return p.NodeNameSpace.Node(id)
}
func (p *probedSpace) Objects() *Node { p.probe("Objects"); return p.NodeNameSpace.Objects() }
func (p *probedSpace) Root() *Node    { p.probe("Root"); return p.NodeNameSpace.Root() }
func (p *probedSpace) Browse(bd *ua.BrowseDescription) *ua.BrowseResult {
	p.probe("Browse")
	return p.NodeNameSpace.Browse(bd)
}
func (p *probedSpace) Attribute(id *ua.NodeID, attr ua.AttributeID) *ua.DataValue {
	p.probe("Attribute")
	return p.NodeNameSpace.Attribute(id, attr)
}
func (p *probedSpace) SetAttribute(id *ua.NodeID, attr ua.AttributeID, dv *ua.DataValue) ua.StatusCode {
	p.probe("SetAttribute")
	return p.NodeNameSpace.SetAttribute(id, attr, dv)
}

// locked returns the methods called with the lock of the request held, and
// forgets what was called.
func (p *probedSpace) locked() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []string
	for m, held := range p.called {
		if held {
			out = append(out, m)
		}
	}
	clear(p.called)
	return out
}

// newProbedSpace adds a NameSpace of the application with a Variable "v"
// below its Objects, and returns it and the Variable.
func newProbedSpace(t *testing.T, srv *Server) (*probedSpace, *Node) {
	t.Helper()
	inner := NewNameSpace("urn:test:probed")
	inner.srv = srv
	p := &probedSpace{NodeNameSpace: inner, srv: srv, called: map[string]bool{}}
	require.Positive(t, srv.AddNamespace(p))
	obj := NewFolderNode(ua.NewNumericNodeID(inner.ID(), id.ObjectsFolder), "Objects")
	inner.addNode(obj)
	v := NewVariableNode(ua.NewStringNodeID(inner.ID(), "v"), "v", int32(1))
	require.NoError(t, v.SetAttribute(ua.AttributeIDAccessLevel, DataValueFromValue(byte(3))))
	require.NoError(t, v.SetAttribute(ua.AttributeIDUserAccessLevel, DataValueFromValue(byte(3))))
	inner.addNode(v)
	obj.AddRef(v, id.HasComponent, true)
	clear(p.called)
	return p, v
}

// TestNameSpaceOffRequests: the services call a NameSpace of the
// application without the lock of the request.
func TestNameSpaceOffRequests(t *testing.T) {
	t.Parallel()
	srv := newTestServer()
	srv.cfg.nodeManagement, srv.cfg.query = true, true
	defer func() { _ = srv.Close() }()
	p, v := newProbedSpace(t, srv)
	_, hdr := activatedSession(t, srv)
	call := func(f func()) []string {
		srv.serviceMu.Lock()
		f()
		srv.serviceMu.Unlock()
		return p.locked()
	}

	t.Run("Read", func(t *testing.T) {
		svc := &AttributeService{srv: srv}
		for _, attr := range []ua.AttributeID{ua.AttributeIDValue, ua.AttributeIDDisplayName, ua.AttributeIDDataType} {
			var resp ua.Response
			assert.Empty(t, call(func() {
				resp, _ = svc.Read(lockedCtx(srv), nil, &ua.ReadRequest{RequestHeader: hdr, NodesToRead: []*ua.ReadValueID{{NodeID: v.ID(), AttributeID: attr}}}, 1)
			}), attr)
			require.Equal(t, ua.StatusOK, resp.(*ua.ReadResponse).Results[0].Status, attr)
		}
	})

	t.Run("Write", func(t *testing.T) {
		svc := &AttributeService{srv: srv}
		var resp ua.Response
		assert.Empty(t, call(func() {
			resp, _ = svc.Write(lockedCtx(srv), nil, &ua.WriteRequest{RequestHeader: hdr, NodesToWrite: []*ua.WriteValue{{
				NodeID: v.ID(), AttributeID: ua.AttributeIDValue, Value: DataValueFromValue(int32(7)),
			}}}, 1)
		}))
		require.Equal(t, ua.StatusOK, resp.(*ua.WriteResponse).Results[0])
		require.Equal(t, int32(7), v.Value().Value.Value())
	})

	t.Run("Query", func(t *testing.T) {
		svc := &QueryService{srv: srv}
		var resp ua.Response
		assert.Empty(t, call(func() {
			resp, _ = svc.QueryFirst(lockedCtx(srv), nil, &ua.QueryFirstRequest{RequestHeader: hdr, NodeTypes: []*ua.NodeTypeDescription{{
				TypeDefinitionNode: ua.NewExpandedNodeID(ua.NewNumericNodeID(0, id.BaseDataVariableType), "", 0),
				DataToReturn:       []*ua.QueryDataDescription{{AttributeID: ua.AttributeIDValue}},
			}}}, 1)
		}))
		require.NotNil(t, resp)
	})

	t.Run("Browse", func(t *testing.T) {
		svc := &ViewService{srv: srv}
		var resp ua.Response
		assert.Empty(t, call(func() {
			resp, _ = svc.Browse(lockedCtx(srv), nil, &ua.BrowseRequest{RequestHeader: hdr, NodesToBrowse: []*ua.BrowseDescription{{
				NodeID: ua.NewNumericNodeID(p.ID(), id.ObjectsFolder), BrowseDirection: ua.BrowseDirectionForward,
				ReferenceTypeID: ua.NewNumericNodeID(0, id.HierarchicalReferences), IncludeSubtypes: true, ResultMask: uint32(ua.BrowseResultMaskAll),
			}}}, 1)
		}))
		require.Equal(t, ua.StatusOK, resp.(*ua.BrowseResponse).Results[0].StatusCode)
	})

	t.Run("TranslateBrowsePaths", func(t *testing.T) {
		svc := &ViewService{srv: srv}
		var resp ua.Response
		assert.Empty(t, call(func() {
			resp, _ = svc.TranslateBrowsePathsToNodeIDs(lockedCtx(srv), nil, &ua.TranslateBrowsePathsToNodeIDsRequest{RequestHeader: hdr, BrowsePaths: []*ua.BrowsePath{{
				StartingNode: ua.NewNumericNodeID(p.ID(), id.ObjectsFolder),
				RelativePath: &ua.RelativePath{Elements: []*ua.RelativePathElement{{
					ReferenceTypeID: ua.NewNumericNodeID(0, id.HierarchicalReferences), IncludeSubtypes: true,
					TargetName: &ua.QualifiedName{NamespaceIndex: p.ID(), Name: "v"},
				}}},
			}}}, 1)
		}))
		require.Equal(t, ua.StatusOK, resp.(*ua.TranslateBrowsePathsToNodeIDsResponse).Results[0].StatusCode)
	})

	t.Run("AddNodes and DeleteNodes", func(t *testing.T) {
		svc := &NodeManagementService{srv: srv}
		added := ua.NewStringNodeID(p.ID(), "added")
		var resp ua.Response
		assert.Empty(t, call(func() {
			resp, _ = svc.AddNodes(lockedCtx(srv), nil, &ua.AddNodesRequest{RequestHeader: hdr, NodesToAdd: []*ua.AddNodesItem{{
				ParentNodeID:       ua.NewExpandedNodeID(ua.NewNumericNodeID(p.ID(), id.ObjectsFolder), "", 0),
				ReferenceTypeID:    ua.NewNumericNodeID(0, id.Organizes),
				RequestedNewNodeID: ua.NewExpandedNodeID(added, "", 0),
				BrowseName:         &ua.QualifiedName{NamespaceIndex: p.ID(), Name: "added"},
				NodeClass:          ua.NodeClassObject,
				TypeDefinition:     ua.NewExpandedNodeID(ua.NewNumericNodeID(0, id.FolderType), "", 0),
			}}}, 1)
		}))
		require.Equal(t, ua.StatusOK, resp.(*ua.AddNodesResponse).Results[0].StatusCode)
		assert.Empty(t, call(func() {
			resp, _ = svc.DeleteNodes(lockedCtx(srv), nil, &ua.DeleteNodesRequest{RequestHeader: hdr, NodesToDelete: []*ua.DeleteNodesItem{{NodeID: added}}}, 1)
		}))
		require.Equal(t, ua.StatusOK, resp.(*ua.DeleteNodesResponse).Results[0])
	})

	t.Run("Call", func(t *testing.T) {
		obj := p.Node(ua.NewNumericNodeID(p.ID(), id.ObjectsFolder))
		m := NewFolderNode(ua.NewStringNodeID(p.ID(), "m"), "m")
		m.SetNodeClass(ua.NodeClassMethod)
		p.addNode(m)
		obj.AddRef(m, id.HasComponent, true)
		srv.RegisterMethod(obj.ID(), m.ID(), func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
			return nil, ua.StatusOK
		})
		clear(p.called)
		svc := &MethodService{srv: srv}
		// A Method with a handler, and one without, whose InstanceDeclaration
		// is looked for.
		for mid, want := range map[*ua.NodeID]ua.StatusCode{m.ID(): ua.StatusOK, ua.NewStringNodeID(p.ID(), "none"): ua.StatusBadMethodInvalid} {
			var resp ua.Response
			assert.Empty(t, call(func() {
				resp, _ = svc.Call(lockedCtx(srv), nil, &ua.CallRequest{RequestHeader: hdr, MethodsToCall: []*ua.CallMethodRequest{{ObjectID: obj.ID(), MethodID: mid}}}, 1)
			}), mid)
			require.Equal(t, want, resp.(*ua.CallResponse).Results[0].StatusCode, mid)
		}
	})

	// A Node of the server whose References, type or deleted References lead
	// to Nodes of the application.
	own := NewNodeNameSpace(srv, "urn:test:own")
	folder := NewFolderNode(ua.NewStringNodeID(own.ID(), "folder"), "folder")
	own.AddNode(folder)
	folder.AddRef(v, id.Organizes, true)
	srv.ns0().Objects().AddRef(folder, id.Organizes, true)
	clear(p.called)

	t.Run("Browse into the application", func(t *testing.T) {
		svc := &ViewService{srv: srv}
		var resp ua.Response
		assert.Empty(t, call(func() {
			resp, _ = svc.Browse(lockedCtx(srv), nil, &ua.BrowseRequest{RequestHeader: hdr, NodesToBrowse: []*ua.BrowseDescription{{
				NodeID: folder.ID(), BrowseDirection: ua.BrowseDirectionForward,
				ReferenceTypeID: ua.NewNumericNodeID(0, id.HierarchicalReferences), IncludeSubtypes: true, ResultMask: uint32(ua.BrowseResultMaskAll),
			}}}, 1)
		}))
		require.Len(t, resp.(*ua.BrowseResponse).Results[0].References, 1)
	})

	t.Run("AddNodes of a type of the application", func(t *testing.T) {
		typ := NewFolderNode(ua.NewStringNodeID(p.ID(), "T"), "T")
		typ.SetNodeClass(ua.NodeClassObjectType)
		require.NoError(t, typ.SetAttribute(ua.AttributeIDIsAbstract, DataValueFromValue(false)))
		typ.AddRef(srv.Node(ua.NewNumericNodeID(0, id.BaseObjectType)), id.HasSubtype, false)
		p.addNode(typ)
		clear(p.called)
		svc := &NodeManagementService{srv: srv}
		var resp ua.Response
		assert.Empty(t, call(func() {
			resp, _ = svc.AddNodes(lockedCtx(srv), nil, &ua.AddNodesRequest{RequestHeader: hdr, NodesToAdd: []*ua.AddNodesItem{{
				ParentNodeID:       ua.NewExpandedNodeID(folder.ID(), "", 0),
				ReferenceTypeID:    ua.NewNumericNodeID(0, id.Organizes),
				RequestedNewNodeID: ua.NewExpandedNodeID(ua.NewStringNodeID(own.ID(), "typed"), "", 0),
				BrowseName:         &ua.QualifiedName{NamespaceIndex: own.ID(), Name: "typed"},
				NodeClass:          ua.NodeClassObject,
				TypeDefinition:     ua.NewExpandedNodeID(typ.ID(), "", 0),
			}}}, 1)
		}))
		require.Equal(t, ua.StatusOK, resp.(*ua.AddNodesResponse).Results[0].StatusCode)
	})

	t.Run("BrowseNext into the application", func(t *testing.T) {
		svc := &ViewService{srv: srv}
		var resp ua.Response
		assert.Empty(t, call(func() {
			resp, _ = svc.Browse(lockedCtx(srv), nil, &ua.BrowseRequest{RequestHeader: hdr, RequestedMaxReferencesPerNode: 1, NodesToBrowse: []*ua.BrowseDescription{{
				NodeID: folder.ID(), BrowseDirection: ua.BrowseDirectionForward,
				ReferenceTypeID: ua.NewNumericNodeID(0, id.HierarchicalReferences), IncludeSubtypes: true, ResultMask: uint32(ua.BrowseResultMaskAll),
			}}}, 1)
		}))
		cp := resp.(*ua.BrowseResponse).Results[0].ContinuationPoint
		require.NotEmpty(t, cp)
		assert.Empty(t, call(func() {
			resp, _ = svc.BrowseNext(lockedCtx(srv), nil, &ua.BrowseNextRequest{RequestHeader: hdr, ContinuationPoints: [][]byte{cp}}, 1)
		}))
		require.Len(t, resp.(*ua.BrowseNextResponse).Results[0].References, 1)
	})

	t.Run("DeleteNodes referenced by the application", func(t *testing.T) {
		gone := NewFolderNode(ua.NewStringNodeID(own.ID(), "gone"), "gone")
		own.AddNode(gone)
		folder.AddRef(gone, id.Organizes, true)
		v.AddRef(gone, id.Organizes, true)
		gone.AddRef(v, id.Organizes, false)
		clear(p.called)
		svc := &NodeManagementService{srv: srv}
		var resp ua.Response
		assert.Empty(t, call(func() {
			resp, _ = svc.DeleteNodes(lockedCtx(srv), nil, &ua.DeleteNodesRequest{RequestHeader: hdr, NodesToDelete: []*ua.DeleteNodesItem{{NodeID: gone.ID(), DeleteTargetReferences: true}}}, 1)
		}))
		require.Equal(t, ua.StatusOK, resp.(*ua.DeleteNodesResponse).Results[0])
	})
}

// TestNameSpaceDecisionOvertaken: a Read or a Write whose session closed
// while a NameSpace of the application answered its last call before the
// operation takes effect is refused, and nothing is written.
func TestNameSpaceDecisionOvertaken(t *testing.T) {
	t.Parallel()
	// run closes the session at the closeAt-th call of the NameSpace (never
	// for 0), and returns the result, the DisplayName after it and the number
	// of calls before the write, SetAttribute, or of all calls of a Read.
	run := func(t *testing.T, write, audit bool, closeAt int) (ua.StatusCode, string, int) {
		srv := newTestServer()
		defer func() { _ = srv.Close() }()
		srv.auditing.Store(audit)
		p, v := newProbedSpace(t, srv)
		require.NoError(t, v.SetAttribute(ua.AttributeIDWriteMask, DataValueFromValue(uint32(0xFFFFFFFF))))
		require.NoError(t, v.SetAttribute(ua.AttributeIDUserWriteMask, DataValueFromValue(uint32(0xFFFFFFFF))))
		sess, hdr := activatedSession(t, srv)
		calls, before := 0, -1
		p.during = func(method string) {
			if method == "SetAttribute" && before < 0 {
				before = calls
			}
			if calls++; calls == closeAt {
				_ = srv.CloseSession(sess.ID)
			}
		}
		svc := &AttributeService{srv: srv}
		srv.serviceMu.Lock()
		defer srv.serviceMu.Unlock()
		if write {
			resp, err := svc.Write(lockedCtx(srv), nil, &ua.WriteRequest{RequestHeader: hdr, NodesToWrite: []*ua.WriteValue{{
				NodeID: v.ID(), AttributeID: ua.AttributeIDDisplayName, Value: DataValueFromValue(ua.NewLocalizedText("x")),
			}}}, 1)
			require.NoError(t, err)
			return resp.(*ua.WriteResponse).Results[0], v.DisplayName().Text, before
		}
		resp, err := svc.Read(lockedCtx(srv), nil, &ua.ReadRequest{RequestHeader: hdr, NodesToRead: []*ua.ReadValueID{{NodeID: v.ID(), AttributeID: ua.AttributeIDDisplayName}}}, 1)
		require.NoError(t, err)
		return resp.(*ua.ReadResponse).Results[0].Status, v.DisplayName().Text, calls
	}
	for _, c := range []struct{ write, audit bool }{{false, false}, {true, false}, {true, true}} {
		st, _, calls := run(t, c.write, c.audit, 0)
		require.Equal(t, ua.StatusOK, st, "%+v", c)
		require.Positive(t, calls)
		st, name, _ := run(t, c.write, c.audit, calls)
		require.NotEqual(t, ua.StatusOK, st, "%+v", c)
		require.Equal(t, "v", name, "nothing written")
	}
}

// TestAddNodesOvertaken: an AddNodes whose type a NameSpace of the
// application holds checks the decision and the NodeId again after asking
// it: a session that closed, or a Node of the application that took the
// NodeId, meanwhile refuses it.
func TestAddNodesOvertaken(t *testing.T) {
	t.Parallel()
	for _, how := range []string{"session closed", "NodeId taken"} {
		t.Run(how, func(t *testing.T) {
			srv := newTestServer()
			defer func() { _ = srv.Close() }()
			srv.cfg.nodeManagement = true
			p, _ := newProbedSpace(t, srv)
			sess, hdr := activatedSession(t, srv)
			typ := NewFolderNode(ua.NewStringNodeID(p.ID(), "T"), "T")
			typ.SetNodeClass(ua.NodeClassObjectType)
			require.NoError(t, typ.SetAttribute(ua.AttributeIDIsAbstract, DataValueFromValue(false)))
			typ.AddRef(srv.Node(ua.NewNumericNodeID(0, id.BaseObjectType)), id.HasSubtype, false)
			p.addNode(typ)
			own := NewNodeNameSpace(srv, "urn:test:own")
			folder := NewFolderNode(ua.NewStringNodeID(own.ID(), "folder"), "folder")
			own.AddNode(folder)
			// The new Node goes to the NameSpace of the application. The type
			// is looked up for the access check, then, after the NodeId was
			// checked, by the checks of the Node: the change comes then.
			added := ua.NewStringNodeID(p.ID(), "typed")
			var once sync.Once
			lookups := 0
			p.onNode = func(id *ua.NodeID) {
				if !id.Equal(typ.ID()) {
					return
				}
				if lookups++; lookups < 2 {
					return
				}
				once.Do(func() {
					if how == "session closed" {
						_ = srv.CloseSession(sess.ID)
					} else {
						p.addNode(NewFolderNode(added, "typed"))
					}
				})
			}
			svc := &NodeManagementService{srv: srv}
			srv.serviceMu.Lock()
			resp, err := svc.AddNodes(lockedCtx(srv), nil, &ua.AddNodesRequest{RequestHeader: hdr, NodesToAdd: []*ua.AddNodesItem{{
				ParentNodeID:       ua.NewExpandedNodeID(folder.ID(), "", 0),
				ReferenceTypeID:    ua.NewNumericNodeID(0, id.Organizes),
				RequestedNewNodeID: ua.NewExpandedNodeID(added, "", 0),
				BrowseName:         &ua.QualifiedName{NamespaceIndex: p.ID(), Name: "typed"},
				NodeClass:          ua.NodeClassObject,
				TypeDefinition:     ua.NewExpandedNodeID(typ.ID(), "", 0),
			}}}, 1)
			srv.serviceMu.Unlock()
			require.NoError(t, err)
			st := resp.(*ua.AddNodesResponse).Results[0].StatusCode
			if how == "session closed" {
				require.NotEqual(t, ua.StatusOK, st)
			} else {
				require.Equal(t, ua.StatusBadNodeIDExists, st)
			}
		})
	}
}

// TestRequestSpace: each method of a NameSpace of the application is called
// without the lock of the request, and within outside it is called in place.
func TestRequestSpace(t *testing.T) {
	t.Parallel()
	srv := newTestServer()
	defer func() { _ = srv.Close() }()
	p, v := newProbedSpace(t, srv)
	ctx := lockedCtx(srv)
	r := inRequest(ctx, p)
	require.IsType(t, requestSpace{}, r)
	require.Equal(t, NameSpace(p), inRequest(context.Background(), p), "without the lock of a request")
	require.Equal(t, NameSpace(srv.ns0()), inRequest(ctx, srv.ns0()), "of the server")
	require.Equal(t, r, inRequest(ctx, r))

	srv.serviceMu.Lock()
	require.Equal(t, "urn:test:probed", r.Name())
	require.Equal(t, p.ID(), r.ID())
	r.SetID(p.ID())
	require.NotNil(t, r.Objects())
	require.Nil(t, r.Root())
	require.Equal(t, v, r.Node(v.ID()))
	require.Equal(t, int32(1), r.Attribute(v.ID(), ua.AttributeIDValue).Value.Value())
	require.Equal(t, ua.StatusOK, r.SetAttribute(v.ID(), ua.AttributeIDValue, DataValueFromValue(int32(2))))
	require.NotNil(t, r.Browse(&ua.BrowseDescription{NodeID: v.ID(), BrowseDirection: ua.BrowseDirectionBoth, ResultMask: uint32(ua.BrowseResultMaskAll)}))
	added := NewFolderNode(ua.NewStringNodeID(p.ID(), "f"), "f")
	require.Equal(t, added, r.AddNode(added))
	require.Equal(t, ua.StatusGood, r.DeleteNode(added.ID()))
	// Nested in outside, the lock is not let go twice.
	outside(ctx, func(context.Context) { require.Equal(t, v, r.Node(v.ID())) })
	srv.serviceMu.Unlock()
	require.Empty(t, p.locked())
}

// TestOfApplication: the NodeIds the server asks a NameSpace of the
// application for.
func TestOfApplication(t *testing.T) {
	t.Parallel()
	srv := newTestServer()
	defer func() { _ = srv.Close() }()
	other := ua.NewNumericNodeID(0, id.Server)
	require.False(t, srv.ofApplication(other), "none added")
	p, v := newProbedSpace(t, srv)
	require.True(t, srv.ofApplication(v.ID()))
	require.False(t, srv.ofApplication(other))
	require.False(t, srv.ofApplication(nil))
	require.False(t, srv.ofApplication(ua.NewNumericNodeID(p.ID()+1, 1)), "no such namespace")

	ctx := lockedCtx(srv)
	srv.serviceMu.Lock()
	require.Equal(t, v, srv.nodeIn(ctx, v.ID()))
	require.NotNil(t, srv.nodeIn(ctx, other))
	called := false
	free := func(srv *Server) func(context.Context) {
		return func(context.Context) {
			if called = srv.serviceMu.TryLock(); called {
				srv.serviceMu.Unlock()
			}
		}
	}
	srv.outsideSpaces(ctx, free(srv))
	srv.serviceMu.Unlock()
	require.True(t, called, "the lock of the request is free")
	require.Empty(t, p.locked())

	// Without a NameSpace of the application, f is called with the lock.
	plain := newTestServer()
	defer func() { _ = plain.Close() }()
	plain.serviceMu.Lock()
	plain.outsideSpaces(lockedCtx(plain), free(plain))
	plain.serviceMu.Unlock()
	require.False(t, called)
}

// newProbedMethod adds to the Objects of p a Method "m" with one Int32 input
// argument and a handler that counts its calls.
func newProbedMethod(t *testing.T, srv *Server, p *probedSpace) (obj, m *Node, ran *atomic.Int32) {
	t.Helper()
	obj = p.NodeNameSpace.Node(ua.NewNumericNodeID(p.ID(), id.ObjectsFolder))
	m = NewFolderNode(ua.NewStringNodeID(p.ID(), "m"), "m")
	m.SetNodeClass(ua.NodeClassMethod)
	p.addNode(m)
	obj.AddRef(m, id.HasComponent, true)
	in := NewVariableNode(ua.NewStringNodeID(p.ID(), "m.in"), "InputArguments", []*ua.ExtensionObject{
		ua.NewExtensionObject(&ua.Argument{Name: "a", DataType: ua.NewNumericNodeID(0, id.Int32), ValueRank: -1}),
	})
	p.addNode(in)
	m.AddRef(in, id.HasProperty, true)
	ran = &atomic.Int32{}
	srv.RegisterMethod(obj.ID(), m.ID(), func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		ran.Add(1)
		return nil, ua.StatusOK
	})
	clear(p.called)
	return obj, m, ran
}

// TestCallNameSpace: Call asks a NameSpace of the application for the Object,
// the Method and its InputArguments without the lock of the request, with
// the results it had with the lock; a call whose session closed while the
// NameSpace answered is refused and the handler does not run.
func TestCallNameSpace(t *testing.T) {
	t.Parallel()
	srv := newTestServer()
	defer func() { _ = srv.Close() }()
	p, _ := newProbedSpace(t, srv)
	obj, m, ran := newProbedMethod(t, srv, p)
	sess, hdr := activatedSession(t, srv)
	svc := &MethodService{srv: srv}
	call := func(objectID *ua.NodeID, args ...any) ua.StatusCode {
		t.Helper()
		vs := make([]*ua.Variant, len(args))
		for i, a := range args {
			vs[i] = ua.MustVariant(a)
		}
		srv.serviceMu.Lock()
		resp, err := svc.Call(lockedCtx(srv), nil, &ua.CallRequest{RequestHeader: hdr, MethodsToCall: []*ua.CallMethodRequest{
			{ObjectID: objectID, MethodID: m.ID(), InputArguments: vs},
		}}, 1)
		srv.serviceMu.Unlock()
		require.NoError(t, err)
		assert.Empty(t, p.locked())
		return resp.(*ua.CallResponse).Results[0].StatusCode
	}
	require.Equal(t, ua.StatusOK, call(obj.ID(), int32(1)))
	require.Equal(t, ua.StatusBadInvalidArgument, call(obj.ID(), "x"))
	require.Equal(t, ua.StatusBadArgumentsMissing, call(obj.ID()))
	require.Equal(t, ua.StatusBadNodeIDUnknown, call(ua.NewStringNodeID(p.ID(), "nothing"), int32(1)))
	require.Equal(t, int32(1), ran.Load())

	t.Run("audit name", func(t *testing.T) {
		srv.serviceMu.Lock()
		name := srv.methodName(lockedCtx(srv), m.ID())
		srv.serviceMu.Unlock()
		require.Equal(t, "m", name)
		assert.Empty(t, p.locked())
	})

	t.Run("nil method", func(t *testing.T) {
		srv.serviceMu.Lock()
		resp, err := svc.Call(lockedCtx(srv), nil, &ua.CallRequest{RequestHeader: hdr, MethodsToCall: []*ua.CallMethodRequest{nil}}, 1)
		srv.serviceMu.Unlock()
		require.NoError(t, err)
		require.Equal(t, ua.StatusBadMethodInvalid, resp.(*ua.CallResponse).Results[0].StatusCode)
	})

	t.Run("session closed meanwhile", func(t *testing.T) {
		// The last call of the NameSpace is that of the check of the
		// arguments, after the decision.
		calls, last := 0, 0
		p.during = func(string) { calls++ }
		require.Equal(t, ua.StatusOK, call(obj.ID(), int32(1)))
		last, calls = calls, 0
		p.during = func(string) {
			if calls++; calls == last {
				_ = srv.CloseSession(sess.ID)
			}
		}
		require.NotEqual(t, ua.StatusOK, call(obj.ID(), int32(1)))
		require.Equal(t, int32(2), ran.Load(), "the handler did not run")
	})
}

// lockedSetID is a NameSpace of the application that records whether the
// lock of the server was held while it was asked, and calls during in its
// first SetID.
type lockedSetID struct {
	*NodeNameSpace
	srv       *Server
	held      bool
	during    func()
	id0       bool // ID reports 0
	panicName bool
}

func (l *lockedSetID) check() {
	if !freeOf(&l.srv.mu) {
		l.held = true
	}
}
func (l *lockedSetID) Name() string {
	l.check()
	if l.panicName {
		panic("name")
	}
	return l.NodeNameSpace.Name()
}
func (l *lockedSetID) SetID(id uint16) {
	l.check()
	l.NodeNameSpace.SetID(id)
	if during := l.during; during != nil {
		l.during = nil
		during()
	}
}
func (l *lockedSetID) ID() uint16 {
	l.check()
	if l.id0 {
		return 0
	}
	return l.NodeNameSpace.ID()
}

// TestAddNamespaceOffLocks: AddNamespace asks a NameSpace for its name, gives
// it its index and asks for it without the lock of the server; another
// addition meanwhile waits for it, so that the index stays its own, and the
// same NameSpace is added once. NamespaceURIs keeps the name it gave; resolve
// asks no NameSpace.
func TestAddNamespaceOffLocks(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		srv := newTestServer()
		defer srv.closeDataCalls(context.Background())
		n := len(srv.Namespaces())

		other := NewNameSpace("urn:test:other")
		l := &lockedSetID{NodeNameSpace: NewNameSpace("urn:test:l"), srv: srv}
		got := make(chan int, 2)
		l.during = func() {
			go func() { got <- srv.AddNamespace(other) }()
			go func() { got <- srv.AddNamespace(l) }()
			synctest.Wait() // both wait for the addition of l
			require.Len(t, srv.Namespaces(), n)
		}
		require.Equal(t, n, srv.AddNamespace(l))
		require.ElementsMatch(t, []int{n, n + 1}, []int{<-got, <-got})
		require.False(t, l.held)
		require.Equal(t, uint16(n), l.ID())
		require.Equal(t, []string{"urn:test:l", "urn:test:other"}, srv.NamespaceURIs()[n:])
		require.Len(t, srv.Namespaces(), n+2)

		zero := &lockedSetID{NodeNameSpace: NewNameSpace("urn:test:zero"), srv: srv, id0: true}
		require.Equal(t, 0, srv.AddNamespace(zero), "a NameSpace that keeps the index 0")
		require.False(t, zero.held)

		bad := &lockedSetID{NodeNameSpace: NewNameSpace("urn:test:bad"), srv: srv, panicName: true}
		require.Equal(t, -1, srv.AddNamespace(bad), "a NameSpace that panics is not added")
		require.Equal(t, n+3, srv.AddNamespace(NewNameSpace("urn:test:after")), "the panic ended the addition")

		uri, ok := srv.namespaceURI(n)
		require.True(t, ok)
		require.Equal(t, "urn:test:l", uri)
		_, ok = srv.namespaceURI(len(srv.Namespaces()))
		require.False(t, ok)
		_, ok = srv.namespaceURI(-1)
		require.False(t, ok)

		e, ok := srv.resolve(ua.NewExpandedNodeID(ua.NewStringNodeID(9, "x"), "urn:test:l", 0))
		require.True(t, ok)
		require.Equal(t, uint16(n), e.NodeID.Namespace())
		_, ok = srv.resolve(ua.NewExpandedNodeID(ua.NewStringNodeID(9, "x"), "urn:test:none", 0))
		require.False(t, ok)
		require.NoError(t, srv.Close())
	})
}
