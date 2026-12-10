// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"fmt"
	"math"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/server/attrs"
	"github.com/otfabric/go-opcua/ua"
)

// pathTest is a server to translate browse paths on.
type pathTest struct {
	t   *testing.T
	srv *Server
	ns  *NodeNameSpace
	svc *ViewService
}

func newPathTest(t *testing.T) *pathTest {
	srv := newTestServer()
	ns, _ := addTestNamespace(srv)
	return &pathTest{t: t, srv: srv, ns: ns, svc: &ViewService{srv: srv, cps: newCPStore[browseContinuation]()}}
}

// node adds a Node of a class with a BrowseName in namespace 0 and a type
// definition, unless typ is nil.
func (p *pathTest) node(nodeID, name string, class ua.NodeClass, typ *Node) *Node {
	n := p.ns.AddNode(NewNode(ua.NewStringNodeID(p.ns.ID(), nodeID), map[ua.AttributeID]*ua.DataValue{
		ua.AttributeIDNodeClass:   DataValueFromValue(uint32(class)),
		ua.AttributeIDBrowseName:  DataValueFromValue(attrs.BrowseName(name)),
		ua.AttributeIDDisplayName: DataValueFromValue(attrs.DisplayName(name, "")),
	}, nil, nil))
	if typ != nil {
		n.AddRef(typ, id.HasTypeDefinition, true)
	}
	return n
}

func (p *pathTest) object(nodeID, name string, typ *Node) *Node {
	return p.node(nodeID, name, ua.NodeClassObject, typ)
}

// hop is an element that follows the hierarchical References.
func hop(name string) *ua.RelativePathElement {
	return &ua.RelativePathElement{
		ReferenceTypeID: ua.NewNumericNodeID(0, id.HierarchicalReferences), IncludeSubtypes: true,
		TargetName: &ua.QualifiedName{Name: name},
	}
}

func hops(names ...string) []*ua.RelativePathElement {
	var out []*ua.RelativePathElement
	for _, n := range names {
		out = append(out, hop(n))
	}
	return out
}

func (p *pathTest) translate(start *Node, elems ...*ua.RelativePathElement) *ua.BrowsePathResult {
	p.t.Helper()
	resp, err := p.svc.TranslateBrowsePathsToNodeIDs(context.Background(), nil, &ua.TranslateBrowsePathsToNodeIDsRequest{
		RequestHeader: reqHeader(),
		BrowsePaths:   []*ua.BrowsePath{{StartingNode: start.ID(), RelativePath: &ua.RelativePath{Elements: elems}}},
	}, 1)
	require.NoError(p.t, err)
	return resp.(*ua.TranslateBrowsePathsToNodeIDsResponse).Results[0]
}

// targets are the Nodes a path has to lead to, all of it.
func (p *pathTest) targets(res *ua.BrowsePathResult, want ...*Node) {
	p.t.Helper()
	require.Equal(p.t, ua.StatusGood, res.StatusCode)
	var got, ids []string
	for _, x := range res.Targets {
		require.Equal(p.t, uint32(math.MaxUint32), x.RemainingPathIndex)
		got = append(got, x.TargetID.NodeID.String())
	}
	for _, n := range want {
		ids = append(ids, n.ID().String())
	}
	require.Equal(p.t, ids, got)
}

// TestTranslate_Targets: "If a Node has multiple targets with the same
// BrowseName, the Server shall return a list of NodeIds" (Part 4 §5.9.4.1), and
// each element is followed from all the targets of the one before (§7.30).
//
// Regression: the path was followed from the first match of each element and
// had one target, so that a path which only the second match has was
// Bad_NoMatch.
func TestTranslate_Targets(t *testing.T) {
	p := newPathTest(t)
	top, a1, a2 := p.object("top", "top", nil), p.object("a1", "a", nil), p.object("a2", "a", nil)
	b1, b2, c := p.object("b1", "b", nil), p.object("b2", "b", nil), p.object("c", "c", nil)
	top.AddRef(a1, id.HasComponent, true)
	top.AddRef(a2, id.HasComponent, true)
	a1.AddRef(b1, id.HasComponent, true)
	a2.AddRef(b2, id.HasComponent, true)
	a2.AddRef(b1, id.Organizes, true) // b1 is reached twice
	a2.AddRef(c, id.Organizes, true)
	a2.AddRef(c, id.HasComponent, true) // twice from one Node

	p.targets(p.translate(top, hops("a")...), a1, a2)
	p.targets(p.translate(top, hops("a", "b")...), b1, b2)
	p.targets(p.translate(top, hops("a", "c")...), c)
	require.Equal(t, ua.StatusBadNoMatch, p.translate(top, hops("a", "d")...).StatusCode)
	require.Equal(t, ua.StatusBadNoMatch, p.translate(top, hops("b")...).StatusCode)

	// Inverse References.
	inverse := hop("a")
	inverse.IsInverse = true
	p.targets(p.translate(b1, inverse), a1, a2)
	// The ReferenceType itself, and all of them.
	exact := hop("c")
	exact.ReferenceTypeID, exact.IncludeSubtypes = ua.NewNumericNodeID(0, id.Organizes), false
	p.targets(p.translate(a2, exact), c)
	exact.ReferenceTypeID = ua.NewNumericNodeID(0, id.HierarchicalReferences)
	require.Equal(t, ua.StatusBadNoMatch, p.translate(a2, exact).StatusCode)
	for _, null := range []*ua.NodeID{nil, ua.NewTwoByteNodeID(0), ua.NewNumericNodeID(0, 0)} {
		exact.ReferenceTypeID = null
		p.targets(p.translate(a2, exact), c)
	}
}

// TestTranslate_Names: the TargetName is the BrowseName of the target, with its
// namespace (Part 4 §7.30, A.2: "If the namespace prefix is omitted then
// namespace index 0 is used"), and the path has to have names (§5.9.4).
//
// Regression: a TargetName in namespace 0 matched a BrowseName of any.
func TestTranslate_Names(t *testing.T) {
	p := newPathTest(t)
	top, other := p.object("top", "top", nil), p.ns.AddNewVariableStringNode("x", int32(1))
	top.AddRef(other, id.HasComponent, true)
	require.Equal(t, p.ns.ID(), other.BrowseName().NamespaceIndex)

	require.Equal(t, ua.StatusBadNoMatch, p.translate(top, hop("x")).StatusCode)
	e := hop("x")
	e.TargetName.NamespaceIndex = p.ns.ID()
	p.targets(p.translate(top, e), other)
	e.TargetName.NamespaceIndex++
	require.Equal(t, ua.StatusBadNoMatch, p.translate(top, e).StatusCode)

	standard := p.object("std", "x", nil)
	top.AddRef(standard, id.HasComponent, true)
	p.targets(p.translate(top, hop("x")), standard)

	require.Equal(t, ua.StatusBadNothingToDo, p.translate(top).StatusCode)
	require.Equal(t, ua.StatusBadNothingToDo, p.svc.translatePath(context.Background(), nil, nil, &ua.BrowsePath{StartingNode: top.ID()}).StatusCode)
	unnamed := hop("")
	for _, elems := range [][]*ua.RelativePathElement{
		{unnamed}, {unnamed, hop("x")}, {hop("x"), unnamed}, {{}}, {nil},
	} {
		require.Equal(t, ua.StatusBadBrowseNameInvalid, p.translate(top, elems...).StatusCode)
	}
	require.Equal(t, ua.StatusBadNodeIDUnknown, p.translate(NewNode(ua.NewStringNodeID(p.ns.ID(), "none"), nil, nil, nil), hop("x")).StatusCode)
}

// TestTranslate_BrowseNameWritten: a Node is found by the BrowseName it has.
//
// Regression: the References to it kept the one it had when they were added.
func TestTranslate_BrowseNameWritten(t *testing.T) {
	p := newPathTest(t)
	top, x, y := p.object("top", "top", nil), p.object("x", "x", nil), p.object("y", "y", nil)
	top.AddRef(x, id.HasComponent, true)
	top.AddRef(y, id.HasComponent, true)
	x.refs = append(x.refs, nil)
	x.appendRef(&ua.ReferenceDescription{NodeID: &ua.ExpandedNodeID{NodeID: top.ID(), ServerIndex: 1}})
	x.appendRef(&ua.ReferenceDescription{NodeID: ua.NewExpandedNodeID(ua.NewStringNodeID(p.ns.ID(), "gone"), "", 0)})

	require.NoError(t, x.SetAttribute(ua.AttributeIDBrowseName, DataValueFromValue(&ua.QualifiedName{NamespaceIndex: 3, Name: "z"})))
	require.Equal(t, ua.StatusBadNoMatch, p.translate(top, hop("x")).StatusCode)
	e := hop("z")
	e.TargetName.NamespaceIndex = 3
	p.targets(p.translate(top, e), x)
	p.targets(p.translate(top, hop("y")), y)
	x.SetBrowseName("w")
	p.targets(p.translate(top, hop("w")), x)
	// Another value is not a BrowseName.
	require.NoError(t, x.SetAttribute(ua.AttributeIDBrowseName, DataValueFromValue("v")))
	require.NoError(t, x.SetAttribute(ua.AttributeIDBrowseName, nil))
	p.targets(p.translate(top, hop("w")), x)
}

// TestTranslate_AddedVariable: the Reference of AddVariable and AddObject has
// the BrowseName of the Node.
//
// Regression: it had its name in namespace 0.
func TestTranslate_AddedVariable(t *testing.T) {
	p := newPathTest(t)
	v := NewVariableNode(ua.NewStringNodeID(p.ns.ID(), "var"), "var", int32(1))
	o := NewFolderNode(ua.NewStringNodeID(p.ns.ID(), "obj"), "obj")
	p.ns.Objects().AddVariable(v)
	p.ns.Objects().AddObject(o)
	for _, n := range []*Node{v, o} {
		e := hop(n.BrowseName().Name)
		e.TargetName.NamespaceIndex = p.ns.ID()
		p.targets(p.translate(p.ns.Objects(), e), n)
	}
}

// TestTranslate_Remote: "a Server may encounter a Reference to a Node in another
// Server which it cannot follow" (Part 4 §5.9.4.2): its NodeId, with the absolute
// namespace URI, and the elements that are left.
func TestTranslate_Remote(t *testing.T) {
	p := newPathTest(t)
	top, a := p.object("top", "top", nil), p.object("a", "a", nil)
	b := p.object("b", "b", nil)
	top.AddRef(a, id.HasComponent, true)
	remote := func(n *Node, name string, e *ua.ExpandedNodeID) {
		n.appendRef(&ua.ReferenceDescription{
			ReferenceTypeID: ua.NewNumericNodeID(0, id.HasComponent), IsForward: true,
			NodeID: e, BrowseName: &ua.QualifiedName{Name: name},
		})
	}
	remote(top, "a", &ua.ExpandedNodeID{NodeID: ua.NewStringNodeID(p.ns.ID(), "there"), ServerIndex: 2})

	res := p.translate(top, hops("a", "b", "c")...)
	require.Equal(t, ua.StatusUncertainReferenceOutOfServer, res.StatusCode)
	require.Equal(t, []*ua.BrowsePathTarget{{
		TargetID: ua.NewExpandedNodeID(ua.NewStringNodeID(0, "there"), p.ns.Name(), 2), RemainingPathIndex: 1,
	}}, res.Targets)

	// The targets here are first. One with a namespace URI stays as it is, one
	// of a namespace that is unknown as well.
	a.AddRef(b, id.HasComponent, true)
	uri := ua.NewExpandedNodeID(ua.NewNumericNodeID(0, 7), "urn:there", 3)
	remote(a, "b", uri)
	unknown := &ua.ExpandedNodeID{NodeID: ua.NewNumericNodeID(99, 7), ServerIndex: 3}
	remote(a, "b", unknown)
	remote(a, "b", uri) // twice
	// The same identifier in another server and another namespace.
	server, namespace := ua.NewExpandedNodeID(ua.NewNumericNodeID(0, 7), "urn:there", 4), ua.NewExpandedNodeID(ua.NewNumericNodeID(0, 7), "urn:where", 3)
	remote(a, "b", server)
	remote(a, "b", namespace)
	res = p.translate(top, hops("a", "b")...)
	require.Equal(t, ua.StatusUncertainReferenceOutOfServer, res.StatusCode)
	require.Equal(t, []*ua.BrowsePathTarget{
		{TargetID: ua.NewExpandedNodeID(b.ID(), "", 0), RemainingPathIndex: math.MaxUint32},
		{TargetID: ua.NewExpandedNodeID(ua.NewStringNodeID(0, "there"), p.ns.Name(), 2), RemainingPathIndex: 1},
		{TargetID: uri, RemainingPathIndex: math.MaxUint32},
		{TargetID: unknown, RemainingPathIndex: math.MaxUint32},
		{TargetID: server, RemainingPathIndex: math.MaxUint32},
		{TargetID: namespace, RemainingPathIndex: math.MaxUint32},
	}, res.Targets)
	_, err := ua.Encode(res)
	require.NoError(t, err)

	// A NamespaceUri of this server is its index; another one leads nowhere.
	remote(a, "c", ua.NewExpandedNodeID(ua.NewStringNodeID(0, "b"), p.ns.Name(), 0))
	remote(a, "c", ua.NewExpandedNodeID(ua.NewStringNodeID(0, "b"), "urn:there", 0))
	p.targets(p.translate(a, hop("c")), b)

	// What reads a value needs a Node of this server.
	rp := &ua.RelativePath{Elements: hops("a", "b")}
	n, st := p.srv.resolveRelativePath(top.ID(), rp, nil)
	require.Equal(t, ua.StatusGood, st)
	require.Equal(t, b.ID(), n)
	rp.Elements = hops("a", "b", "c")
	_, st = p.srv.resolveRelativePath(top.ID(), rp, nil)
	require.Equal(t, ua.StatusBadNoMatch, st)
	rp.Elements = hops("d")
	_, st = p.srv.resolveRelativePath(top.ID(), rp, nil)
	require.Equal(t, ua.StatusBadNoMatch, st)
	for _, rp := range []*ua.RelativePath{nil, {}} {
		_, st = p.srv.resolveRelativePath(top.ID(), rp, nil)
		require.Equal(t, ua.StatusBadBrowseNameInvalid, st)
	}
}

// TestTranslate_Visible: the Nodes that may not be browsed are not targets, the
// others are.
func TestTranslate_Visible(t *testing.T) {
	p := newPathTest(t)
	ac := &viewSwitch{browse: map[string]bool{}}
	p.srv.cfg.accessController = ac
	top, x1, x2 := p.object("top", "top", nil), p.object("x1", "x", nil), p.object("x2", "x", nil)
	top.AddRef(x1, id.HasComponent, true)
	top.AddRef(x2, id.HasComponent, true)
	ac.browse[x1.ID().String()] = true
	p.targets(p.translate(top, hop("x")), x2)
	ac.browse[x2.ID().String()] = true
	require.Equal(t, ua.StatusBadNoMatch, p.translate(top, hop("x")).StatusCode)
}

// TestTranslate_Declared: "the NodeId of the Node based on the type definition
// of the starting Node is returned as the first NodeId in the list" (Part 4
// §5.9.4.1).
func TestTranslate_Declared(t *testing.T) {
	p := newPathTest(t)
	baseType := p.srv.Node(ua.NewNumericNodeID(0, id.BaseObjectType))
	folderType := p.srv.Node(ua.NewNumericNodeID(0, id.FolderType))
	objectType := func(name string, super *Node) *Node {
		n := p.node(name, name, ua.NodeClassObjectType, nil)
		super.AddRef(n, id.HasSubtype, true)
		return n
	}
	pumpType := objectType("PumpType", baseType)
	bigPumpType := objectType("BigPumpType", pumpType)
	boilerType := objectType("BoilerType", baseType)
	bigBoilerType := objectType("BigBoilerType", boilerType)
	// BoilerType has a Pump, which has a Motor besides what PumpType has.
	boilerType.AddRef(p.object("BoilerType.Pump", "Pump", pumpType), id.HasComponent, true)
	p.ns.Node(ua.NewStringNodeID(p.ns.ID(), "BoilerType.Pump")).AddRef(
		p.object("BoilerType.Pump.Motor", "Motor", baseType), id.HasComponent, true)
	pumpType.AddRef(p.object("PumpType.Valve", "Valve", folderType), id.HasComponent, true)
	boilerType.AddRef(p.node("BoilerType.Start", "Start", ua.NodeClassMethod, nil), id.HasComponent, true)

	boiler := p.object("boiler", "boiler", bigBoilerType)
	add := func(to *Node, nodeID, name string, typ *Node) *Node {
		n := p.object(nodeID, name, typ)
		to.AddRef(n, id.HasComponent, true)
		return n
	}
	otherPump := add(boiler, "otherPump", "Pump", baseType)
	folderPump := add(boiler, "folderPump", "Pump", folderType)
	pump := add(boiler, "pump", "Pump", bigPumpType) // a subtype of the PumpType
	p.targets(p.translate(boiler, hop("Pump")), pump, otherPump, folderPump)

	// The Valve is that of the type of the pump, the Motor that of the Pump
	// which the BoilerType declares.
	valve1 := add(pump, "valve1", "Valve", baseType)
	valve2 := add(pump, "valve2", "Valve", folderType)
	otherMotor := add(otherPump, "otherMotor", "Motor", baseType)
	motorVar := p.node("motorVar", "Motor", ua.NodeClassVariable, nil)
	pump.AddRef(motorVar, id.HasComponent, true)
	motor := add(pump, "motor", "Motor", baseType)
	p.targets(p.translate(boiler, hops("Pump", "Valve")...), valve2, valve1)
	p.targets(p.translate(boiler, hops("Pump", "Motor")...), motor, motorVar, otherMotor)
	// The pump itself has no declaration of the Motor.
	p.targets(p.translate(pump, hop("Motor")), motorVar, motor)

	// A Method has no type definition.
	boiler.AddRef(p.object("start", "Start", baseType), id.HasComponent, true)
	method := p.node("method", "Start", ua.NodeClassMethod, nil)
	boiler.AddRef(method, id.HasComponent, true)
	p.targets(p.translate(boiler, hop("Start")), method, p.ns.Node(ua.NewStringNodeID(p.ns.ID(), "start")))

	// Without a similar Node, and without a declaration, the order is that of
	// the References; a type that does not exist, or that is a subtype of
	// itself, changes nothing.
	plain := p.object("plain", "plain", boilerType)
	q1, q2 := add(plain, "q1", "Pump", nil), add(plain, "q2", "Pump", nil)
	p.targets(p.translate(plain, hop("Pump")), q1, q2)
	gone := p.object("gone", "gone", nil)
	gone.appendRef(&ua.ReferenceDescription{
		ReferenceTypeID: ua.NewNumericNodeID(0, id.HasTypeDefinition), IsForward: true,
		NodeID: ua.NewExpandedNodeID(ua.NewStringNodeID(p.ns.ID(), "noType"), "", 0),
	})
	g1, g2 := add(gone, "g1", "Pump", nil), add(gone, "g2", "Pump", nil)
	p.targets(p.translate(gone, hop("Pump")), g1, g2)
	loop := p.node("LoopType", "LoopType", ua.NodeClassObjectType, nil)
	loop.AddRef(loop, id.HasSubtype, true)
	looped := p.object("looped", "looped", loop)
	l1, l2 := add(looped, "l1", "Pump", loop), add(looped, "l2", "Pump", loop)
	p.targets(p.translate(looped, hop("Pump")), l1, l2)
	loopBoiler := p.object("loopBoiler", "loopBoiler", boilerType)
	m1, m2 := add(loopBoiler, "m1", "Pump", loop), add(loopBoiler, "m2", "Pump", loop)
	p.targets(p.translate(loopBoiler, hop("Pump")), m1, m2)
}

// TestTranslate_Bounds: Bad_TooManyMatches and Bad_QueryTooComplex (Part 4
// §5.9.4.4).
func TestTranslate_Bounds(t *testing.T) {
	t.Parallel()
	p := newPathTest(t)
	top := p.object("top", "top", nil)
	for i := range maxPathTargets {
		top.AddRef(p.object(fmt.Sprintf("x%d", i), "x", nil), id.HasComponent, true)
	}
	res := p.translate(top, hop("x"))
	require.Equal(t, ua.StatusGood, res.StatusCode)
	require.Len(t, res.Targets, maxPathTargets)
	top.AddRef(p.object("more", "x", nil), id.HasComponent, true)
	res = p.translate(top, hop("x"))
	require.Equal(t, ua.StatusBadTooManyMatches, res.StatusCode)
	require.Empty(t, res.Targets)

	// A path that goes round.
	inverse := hop("top")
	inverse.IsInverse = true
	var path []*ua.RelativePathElement
	for range 100 {
		path = append(path, hop("x"), inverse)
	}
	res = p.translate(top, path...)
	require.Equal(t, ua.StatusBadQueryTooComplex, res.StatusCode)
	require.Empty(t, res.Targets)

	// The References of a type with many instances.
	typ := p.srv.Node(ua.NewNumericNodeID(0, id.FolderType))
	for range maxPathTypeReferences/8 + 1 {
		typ.refs = append(typ.refs, nil)
	}
	var names []string
	a := p.object("a", "n0", typ)
	start := a
	for i := range 9 {
		names = append(names, fmt.Sprintf("n%d", i+1))
		b, c := p.object(fmt.Sprintf("b%d", i), names[i], typ), p.object(fmt.Sprintf("c%d", i), names[i], typ)
		a.AddRef(b, id.HasComponent, true)
		a.AddRef(c, id.HasComponent, true)
		a = b
	}
	require.Equal(t, ua.StatusGood, p.translate(start, hops(names[:4]...)...).StatusCode)
	require.Equal(t, ua.StatusBadQueryTooComplex, p.translate(start, hops(names...)...).StatusCode)
}
