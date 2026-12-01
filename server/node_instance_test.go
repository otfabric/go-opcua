// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// instanceFixture has the ObjectTypes Base and its subtype Sub, with the
// InstanceDeclarations of TestAddNodes_MandatoryChildren.
type instanceFixture struct {
	*addNodesFixture
	base, sub, part *Node
}

// declare adds the InstanceDeclaration name below parent.
func (f *instanceFixture) declare(parent, typ *Node, path, name string, class ua.NodeClass, ref, rule uint32) *Node {
	nid := ua.NewStringNodeID(f.ns.ID(), path)
	var n *Node
	if class == ua.NodeClassVariable {
		n = NewVariableNode(nid, name, int32(7))
	} else {
		n = NewFolderNode(nid, name)
		n.SetNodeClass(class)
	}
	f.ns.AddNode(n)
	if typ != nil {
		n.AddRef(typ, id.HasTypeDefinition, true)
	}
	if rule != 0 {
		n.AddRef(f.srv.Node(ua.NewNumericNodeID(0, rule)), id.HasModellingRule, true)
	}
	parent.AddRef(n, RefType(ref), true)
	return n
}

func (f *instanceFixture) objectType(name string, super *Node) *Node {
	n := NewFolderNode(ua.NewStringNodeID(f.ns.ID(), name), name)
	n.SetNodeClass(ua.NodeClassObjectType)
	f.ns.AddNode(n)
	super.AddRef(n, id.HasSubtype, true)
	return n
}

func newInstanceFixture(t *testing.T) *instanceFixture {
	t.Helper()
	f := &instanceFixture{addNodesFixture: newAddNodesFixture(t)}
	ns0 := func(i uint32) *Node { return f.srv.Node(ua.NewNumericNodeID(0, i)) }
	object, variable, property := ns0(id.BaseObjectType), ns0(id.BaseDataVariableType), ns0(id.PropertyType)
	const mandatory, optional = id.ModellingRuleMandatory, id.ModellingRuleOptional

	// PartType has a Mandatory Unit.
	f.part = f.objectType("PartType", object)
	f.declare(f.part, property, "PartType.Unit", "Unit", ua.NodeClassVariable, id.HasProperty, mandatory)
	f.declare(f.part, property, "PartType.Hint", "Hint", ua.NodeClassVariable, id.HasProperty, optional)

	f.base = f.objectType("BaseT", object)
	setpoint := f.declare(f.base, variable, "Base.Setpoint", "Setpoint", ua.NodeClassVariable, id.HasComponent, mandatory)
	setpoint.SetDescription("the setpoint", "en")
	f.declare(f.base, property, "Base.Optional", "Optional", ua.NodeClassVariable, id.HasProperty, optional)
	f.declare(f.base, property, "Base.NoRule", "NoRule", ua.NodeClassVariable, id.HasProperty, 0)
	part := f.declare(f.base, f.part, "Base.Part", "Part", ua.NodeClassObject, id.HasComponent, mandatory)
	// Two References between two declarations (Part 3 §6.4.3).
	f.base.AddRef(part, id.Organizes, true)
	f.declare(part, variable, "Base.Part.Level", "Level", ua.NodeClassVariable, id.HasComponent, mandatory)
	f.declare(f.base, nil, "Base.Reset", "Reset", ua.NodeClassMethod, id.HasComponent, mandatory)
	// Not a hierarchical Reference.
	f.declare(f.base, object, "Base.Other", "Other", ua.NodeClassObject, id.HasDescription, mandatory)
	f.base.addRemoteRef(&ua.ReferenceDescription{ReferenceTypeID: ua.NewNumericNodeID(0, id.HasComponent), IsForward: true,
		NodeID: ua.NewExpandedNodeID(ua.NewNumericNodeID(0, 1), "", 1)})

	// Sub overrides Setpoint, and makes Optional Mandatory.
	f.sub = f.objectType("SubT", f.base)
	f.declare(f.sub, variable, "Sub.Setpoint", "Setpoint", ua.NodeClassVariable, id.HasOrderedComponent, mandatory)
	f.declare(f.sub, property, "Sub.Optional", "Optional", ua.NodeClassVariable, id.HasProperty, mandatory)
	return f
}

// addOf adds the Object name of the type typ.
func (f *instanceFixture) addOf(t *testing.T, name string, typ *Node) (*Node, ua.StatusCode) {
	t.Helper()
	return f.add(t, name, ua.NodeClassObject, nil, func(i *ua.AddNodesItem) {
		i.TypeDefinition = ua.NewExpandedNodeID(typ.ID(), "", 0)
	})
}

// children are the Nodes below n by their BrowseNames, with the ReferenceTypes.
func (f *instanceFixture) children(n *Node) (map[string]*Node, map[string][]uint32) {
	nodes, refs := map[string]*Node{}, map[string][]uint32{}
	for _, r := range n.allRefs() {
		if t := standardID(r.ReferenceTypeID); r.IsForward && t != id.HasTypeDefinition && t != id.HasModellingRule {
			c := f.srv.Node(r.NodeID.NodeID)
			nodes[c.BrowseName().Name] = c
			refs[c.BrowseName().Name] = append(refs[c.BrowseName().Name], t)
		}
	}
	return nodes, refs
}

// TestAddNodes_MandatoryChildren: "All Nodes with a ModellingRule of Mandatory
// shall be created or an existing Node shall be referenced that conforms to the
// InstanceDeclaration" (Part 4 §5.8.2.1, Part 3 §6.4.2).
func TestAddNodes_MandatoryChildren(t *testing.T) {
	f := newInstanceFixture(t)
	n, st := f.addOf(t, "base", f.base)
	require.Equal(t, ua.StatusOK, st)
	nodes, refs := f.children(n)
	require.Equal(t, map[string][]uint32{
		"Setpoint": {id.HasComponent}, "Part": {id.HasComponent, id.Organizes}, "Reset": {id.HasComponent},
	}, refs)

	// A copy of the InstanceDeclaration, with its Attributes and type.
	decl := f.srv.Node(ua.NewStringNodeID(f.ns.ID(), "Base.Setpoint"))
	sp := nodes["Setpoint"]
	require.NotEqual(t, decl.ID().String(), sp.ID().String())
	require.Equal(t, f.ns.ID(), sp.ID().Namespace())
	require.Equal(t, decl.BrowseName(), sp.BrowseName())
	require.Equal(t, "the setpoint", sp.Description().Text)
	require.Equal(t, ua.NodeClassVariable, sp.NodeClass())
	require.EqualValues(t, id.BaseDataVariableType, nodeTypeDefinition(sp).IntID())
	require.Equal(t, int32(7), f.read(t, sp, ua.AttributeIDValue))
	require.Nil(t, modellingRule(sp))
	// It is another Variable.
	require.NoError(t, sp.SetAttribute(ua.AttributeIDValue, DataValueFromValue(int32(8))))
	require.Equal(t, int32(7), f.read(t, decl, ua.AttributeIDValue))

	// A Method is the InstanceDeclaration itself.
	require.Equal(t, "Base.Reset", nodes["Reset"].ID().StringID())

	// The Nodes below the declaration and those of its type.
	_, refs = f.children(nodes["Part"])
	require.Equal(t, map[string][]uint32{"Level": {id.HasComponent}, "Unit": {id.HasProperty}}, refs)

	// Two instances have their own children.
	other, st := f.addOf(t, "base2", f.base)
	require.Equal(t, ua.StatusOK, st)
	nodes2, _ := f.children(other)
	require.NotSame(t, nodes["Part"], nodes2["Part"])
}

// TestAddNodes_InheritedChildren: those of the supertypes, unless the subtype
// overrides them (Part 3 §6.3.3.3).
func TestAddNodes_InheritedChildren(t *testing.T) {
	f := newInstanceFixture(t)
	n, st := f.addOf(t, "sub", f.sub)
	require.Equal(t, ua.StatusOK, st)
	_, refs := f.children(n)
	require.Equal(t, map[string][]uint32{
		"Setpoint": {id.HasOrderedComponent}, "Optional": {id.HasProperty},
		"Part": {id.HasComponent, id.Organizes}, "Reset": {id.HasComponent},
	}, refs)
}

// TestAddNodes_ChildrenOfStandardTypes: a type of namespace 0.
func TestAddNodes_ChildrenOfStandardTypes(t *testing.T) {
	f := newInstanceFixture(t)
	n, st := f.addOf(t, "file", f.srv.Node(ua.NewNumericNodeID(0, id.FileType)))
	require.Equal(t, ua.StatusOK, st)
	nodes, _ := f.children(n)
	for _, name := range []string{"Size", "Writable", "UserWritable", "OpenCount", "Open", "Close", "Read", "Write", "GetPosition", "SetPosition"} {
		require.Contains(t, nodes, name)
	}
	require.NotContains(t, nodes, "MimeType")
	require.Equal(t, f.ns.ID(), nodes["Size"].ID().Namespace())
	// A Variable without a Value has a null one.
	dv := f.ns.Attribute(nodes["Size"].ID(), ua.AttributeIDValue)
	require.Equal(t, ua.StatusOK, dv.Status)
	// The RolePermissions are those of the declaration.
	decl := f.srv.Node(ua.NewNumericNodeID(0, id.FileTypeSize))
	decl.rolePermissions = []*ua.RolePermissionType{{RoleID: ua.RoleOperator.NodeID(), Permissions: ua.PermissionTypeBrowse}}
	n, _ = f.addOf(t, "file2", f.srv.Node(ua.NewNumericNodeID(0, id.FileType)))
	nodes, _ = f.children(n)
	require.Equal(t, decl.rolePermissions, nodes["Size"].rolePermissions)
}

// TestAddNodes_ChildValueFunction: the value function of a declaration is not
// asked.
func TestAddNodes_ChildValueFunction(t *testing.T) {
	f := newInstanceFixture(t)
	typ := f.objectType("FuncT", f.base)
	decl := NewVariableNode(ua.NewStringNodeID(f.ns.ID(), "FuncT.F"), "F", func() *ua.DataValue { panic("asked") })
	f.ns.AddNode(decl)
	decl.AddRef(f.srv.Node(ua.NewNumericNodeID(0, id.ModellingRuleMandatory)), id.HasModellingRule, true)
	typ.AddRef(decl, id.HasComponent, true)
	n, st := f.addOf(t, "func", typ)
	require.Equal(t, ua.StatusOK, st)
	nodes, _ := f.children(n)
	require.Nil(t, f.read(t, nodes["F"], ua.AttributeIDValue))
}

// TestAddNodes_ChildrenLimit: a type whose instances have an instance of it.
func TestAddNodes_ChildrenLimit(t *testing.T) {
	f := newInstanceFixture(t)
	typ := f.objectType("LoopT", f.base)
	f.declare(typ, typ, "LoopT.Loop", "Loop", ua.NodeClassObject, id.HasComponent, id.ModellingRuleMandatory)
	n, st := f.addOf(t, "loop", typ)
	require.Equal(t, ua.StatusBadResourceUnavailable, st)
	require.Nil(t, n)

	// A Reference of the type to a Node that is gone declares nothing.
	dangling := f.objectType("DanglingT", f.srv.Node(ua.NewNumericNodeID(0, id.BaseObjectType)))
	gone := f.declare(dangling, nil, "DanglingT.gone", "gone", ua.NodeClassVariable, id.HasProperty, id.ModellingRuleMandatory)
	require.Equal(t, ua.StatusGood, f.ns.DeleteNode(gone.ID()))
	n, st = f.addOf(t, "dangling", dangling)
	require.Equal(t, ua.StatusOK, st)
	nodes, _ := f.children(n)
	require.Empty(t, nodes)

	wide := f.objectType("WideT", f.srv.Node(ua.NewNumericNodeID(0, id.BaseObjectType)))
	for i := range maxInstanceNodes {
		name := fmt.Sprintf("n%d", i)
		f.declare(wide, nil, "WideT."+name, name, ua.NodeClassVariable, id.HasProperty, id.ModellingRuleMandatory)
	}
	n, st = f.addOf(t, "wide", wide)
	require.Equal(t, ua.StatusOK, st)
	nodes, _ = f.children(n)
	require.Len(t, nodes, maxInstanceNodes)
	f.declare(wide, nil, "WideT.more", "more", ua.NodeClassVariable, id.HasProperty, id.ModellingRuleMandatory)
	_, st = f.addOf(t, "wider", wide)
	require.Equal(t, ua.StatusBadResourceUnavailable, st)
}

// keepingNameSpace is a NameSpace of an application that keeps Nodes.
type keepingNameSpace struct{ *NodeNameSpace }

// TestAddNodes_ChildrenNamespace: the server assigns the NodeIds of the children
// in a NodeNameSpace of the application only.
func TestAddNodes_ChildrenNamespace(t *testing.T) {
	f := newInstanceFixture(t)
	f.srv.cfg.accessController = &nmController{allow: true}
	keeping := &keepingNameSpace{NewNameSpace("urn:keeping")}
	f.srv.AddNamespace(keeping)
	// Namespace 0 needs the permissions too (Part 3 §8.55), and its types the one
	// to see them.
	granted := func(p ua.PermissionType) []*ua.RolePermissionType {
		return []*ua.RolePermissionType{{RoleID: ua.RoleAnonymous.NodeID(), Permissions: p}}
	}
	require.NoError(t, f.srv.SetNamespaceDefaults("http://opcfoundation.org/UA/", NamespaceDefaults{RolePermissions: granted(ua.PermissionTypeAddNode | ua.PermissionTypeBrowse)}))
	f.obj.rolePermissions = granted(ua.PermissionTypeAddReference)
	for _, ns := range []uint16{0, keeping.ID()} {
		in := func(typ *Node, name string) ua.StatusCode {
			_, st := f.add(t, name, ua.NodeClassObject, nil, func(i *ua.AddNodesItem) {
				i.RequestedNewNodeID = ua.NewExpandedNodeID(ua.NewStringNodeID(ns, name), "", 0)
				i.TypeDefinition = ua.NewExpandedNodeID(typ.ID(), "", 0)
			})
			return st
		}
		require.Equal(t, ua.StatusBadNodeIDRejected, in(f.base, fmt.Sprintf("base%d", ns)))
		name := fmt.Sprintf("plain%d", ns)
		require.Equal(t, ua.StatusOK, in(f.srv.Node(ua.NewNumericNodeID(0, id.BaseObjectType)), name))
		require.NotNil(t, f.srv.Node(ua.NewStringNodeID(ns, name)))
	}
}

// TestAddNodes_AssignedNodeID: "If the Client does not want to request a NodeId,
// then it sets the value of this parameter to the null expanded NodeId" (Part 4
// §5.8.2.2).
func TestAddNodes_AssignedNodeID(t *testing.T) {
	f := newInstanceFixture(t)
	// The next NodeIds are in use.
	next := f.ns.GetNextNodeID()
	f.ns.AddNode(NewFolderNode(ua.NewNumericNodeID(f.ns.ID(), next+1), "used"))
	other := NewNodeNameSpace(f.srv, "urn:test:other")
	add := func(change func(*ua.AddNodesItem)) *ua.AddNodesResult {
		t.Helper()
		item := &ua.AddNodesItem{
			ParentNodeID: ua.NewExpandedNodeID(f.obj.ID(), "", 0), ReferenceTypeID: ua.NewNumericNodeID(0, id.Organizes),
			BrowseName: &ua.QualifiedName{NamespaceIndex: other.ID(), Name: fmt.Sprint(f.ns.GetNextNodeID())},
			NodeClass:  ua.NodeClassObject, TypeDefinition: ua.NewNumericExpandedNodeID(0, id.BaseObjectType),
		}
		change(item)
		resp, err := f.svc.AddNodes(context.Background(), nil, &ua.AddNodesRequest{RequestHeader: reqHeader(), NodesToAdd: []*ua.AddNodesItem{item}}, 1)
		require.NoError(t, err)
		return resp.(*ua.AddNodesResponse).Results[0]
	}
	objects := ua.NewNumericExpandedNodeID(0, id.ObjectsFolder)
	for _, tc := range []struct {
		change func(*ua.AddNodesItem)
		ns     uint16
	}{
		// The namespace of the parent, of the BrowseName, the first one.
		{func(*ua.AddNodesItem) {}, f.ns.ID()},
		{func(i *ua.AddNodesItem) { i.RequestedNewNodeID = ua.NewTwoByteExpandedNodeID(0) }, f.ns.ID()},
		{func(i *ua.AddNodesItem) { i.ParentNodeID = objects }, other.ID()},
		{func(i *ua.AddNodesItem) { i.ParentNodeID, i.BrowseName.NamespaceIndex = objects, 99 }, f.ns.ID()},
	} {
		res := add(tc.change)
		require.Equal(t, ua.StatusOK, res.StatusCode)
		require.Equal(t, tc.ns, res.AddedNodeID.Namespace())
		require.NotEqual(t, next+1, res.AddedNodeID.IntID())
		require.NotNil(t, f.srv.Node(res.AddedNodeID))
	}
	require.Equal(t, ua.StatusBadBrowseNameInvalid, add(func(i *ua.AddNodesItem) { i.ParentNodeID, i.BrowseName = nil, nil }).StatusCode)

	// No namespace of the application.
	f.srv = newTestServer()
	f.srv.cfg.nodeManagement = true
	f.svc = &NodeManagementService{srv: f.srv}
	require.Equal(t, ua.StatusBadNodeIDRejected, add(func(i *ua.AddNodesItem) { i.ParentNodeID = objects }).StatusCode)
}

// TestAddNodes_BrowseNameDuplicated: "The browse name is not unique among nodes
// that share the same relationship with the parent" (Part 4 §5.8.2.4).
func TestAddNodes_BrowseNameDuplicated(t *testing.T) {
	f := newInstanceFixture(t)
	add := func(node, name string, ns uint16, ref uint32) ua.StatusCode {
		_, st := f.add(t, node, ua.NodeClassObject, nil, func(i *ua.AddNodesItem) {
			i.BrowseName = &ua.QualifiedName{NamespaceIndex: ns, Name: name}
			i.ReferenceTypeID = ua.NewNumericNodeID(0, ref)
		})
		return st
	}
	ns := f.ns.ID()
	require.Equal(t, ua.StatusOK, add("n1", "Twin", ns, id.Organizes))
	require.Equal(t, ua.StatusBadBrowseNameDuplicated, add("n2", "Twin", ns, id.Organizes))
	require.Equal(t, ua.StatusOK, add("n3", "Twin", ns, id.HasComponent), "another relationship")
	require.Equal(t, ua.StatusOK, add("n4", "Twin", 0, id.Organizes), "another BrowseName")
	// A Node that is deleted, whose Reference its source still has.
	require.Equal(t, ua.StatusGood, f.ns.DeleteNode(ua.NewStringNodeID(ns, "n1")))
	require.Equal(t, ua.StatusOK, add("n5", "Twin", ns, id.Organizes))
}

// TestAddNodes_TypeDefinition: "This parameter shall be null for all NodeClasses
// other than Object and Variable in which case it shall be provided" (Part 4
// §5.8.2.2), and an abstract type has no instances (Part 3 §5.5.2).
func TestAddNodes_TypeDefinition(t *testing.T) {
	f := newInstanceFixture(t)
	abstract := f.objectType("AbstractT", f.base)
	abstract.setAttr(ua.AttributeIDIsAbstract, DataValueFromValue(true))
	_, st := f.addOf(t, "abstract", abstract)
	require.Equal(t, ua.StatusBadTypeDefinitionInvalid, st)
	for _, class := range []ua.NodeClass{ua.NodeClassObject, ua.NodeClassVariable} {
		_, st := f.add(t, "untyped", class, nil, func(i *ua.AddNodesItem) { i.TypeDefinition = nil })
		require.Equal(t, ua.StatusBadTypeDefinitionInvalid, st)
	}
	_, st = f.add(t, "method", ua.NodeClassMethod, nil, func(i *ua.AddNodesItem) {
		i.TypeDefinition = ua.NewNumericExpandedNodeID(0, id.BaseObjectType)
	})
	require.Equal(t, ua.StatusBadTypeDefinitionInvalid, st)
}

// TestAddNodes_TypeDefaults: "If an Attribute value is null, the Server shall use
// the default values from the TypeDefinitionNode" (Part 4 §5.8.2.2).
func TestAddNodes_TypeDefaults(t *testing.T) {
	f := newInstanceFixture(t)
	typ, st := f.add(t, "VT", ua.NodeClassVariableType, &ua.VariableTypeAttributes{
		SpecifiedAttributes: uint32(ua.NodeAttributesMaskValue | ua.NodeAttributesMaskDataType | ua.NodeAttributesMaskValueRank | ua.NodeAttributesMaskArrayDimensions),
		Value:               ua.MustVariant([]int32{1, 2}), DataType: ua.NewNumericNodeID(0, id.Int32), ValueRank: 1, ArrayDimensions: []uint32{2},
	}, func(i *ua.AddNodesItem) { i.ReferenceTypeID = ua.NewNumericNodeID(0, id.Organizes) })
	require.Equal(t, ua.StatusOK, st)
	add := func(name string, a *ua.VariableAttributes) *Node {
		t.Helper()
		var attributes any
		if a != nil {
			attributes = a
		}
		n, st := f.add(t, name, ua.NodeClassVariable, attributes, func(i *ua.AddNodesItem) { i.TypeDefinition = ua.NewExpandedNodeID(typ.ID(), "", 0) })
		require.Equal(t, ua.StatusOK, st)
		return n
	}
	n := add("defaults", nil)
	require.Equal(t, []int32{1, 2}, f.read(t, n, ua.AttributeIDValue))
	require.True(t, n.DataType().NodeID.Equal(ua.NewNumericNodeID(0, id.Int32)))
	require.Equal(t, int32(1), f.read(t, n, ua.AttributeIDValueRank))
	require.Equal(t, []uint32{2}, f.read(t, n, ua.AttributeIDArrayDimensions))

	// Those that the Client specifies; a null DataType is none.
	n = add("specified", &ua.VariableAttributes{
		SpecifiedAttributes: uint32(ua.NodeAttributesMaskValue | ua.NodeAttributesMaskDataType | ua.NodeAttributesMaskArrayDimensions),
		Value:               ua.MustVariant([]int32{3}), DataType: ua.NewTwoByteNodeID(0), ArrayDimensions: []uint32{5},
	})
	require.Equal(t, []int32{3}, f.read(t, n, ua.AttributeIDValue))
	require.True(t, n.DataType().NodeID.Equal(ua.NewNumericNodeID(0, id.Int32)))
	require.Equal(t, []uint32{5}, f.read(t, n, ua.AttributeIDArrayDimensions))
}

// TestDeleteNodes_Children: "Servers may delete additional Nodes [...] like child
// Nodes that exist based on a TypeDefinition" (Part 4 §5.8.4.1).
func TestDeleteNodes_Children(t *testing.T) {
	f := newInstanceFixture(t)
	del := func(n *Node) ua.StatusCode {
		t.Helper()
		resp, err := f.svc.DeleteNodes(context.Background(), nil, &ua.DeleteNodesRequest{RequestHeader: reqHeader(),
			NodesToDelete: []*ua.DeleteNodesItem{{NodeID: n.ID(), DeleteTargetReferences: true}}}, 1)
		require.NoError(t, err)
		return resp.(*ua.DeleteNodesResponse).Results[0]
	}
	before := len(f.ns.nodes)
	n, _ := f.addOf(t, "gone", f.base)
	require.Len(t, f.ns.nodes, before+5)
	require.Equal(t, ua.StatusOK, del(n))
	require.Len(t, f.ns.nodes, before, "the InstanceDeclarations are left")

	// What another Node has too stays, and so does what was replaced or what
	// another server has.
	n, _ = f.addOf(t, "shared", f.base)
	nodes, _ := f.children(n)
	f.obj.AddRef(nodes["Part"], id.Organizes, true)
	setpoint := NewVariableNode(nodes["Setpoint"].ID(), "Setpoint", int32(1))
	f.ns.AddNode(setpoint)
	require.Equal(t, ua.StatusOK, del(n))
	require.Same(t, nodes["Part"], f.srv.Node(nodes["Part"].ID()))
	require.Same(t, setpoint, f.srv.Node(setpoint.ID()))
	_, refs := f.children(nodes["Part"])
	require.Len(t, refs, 2)

	n, _ = f.addOf(t, "remote", f.base)
	nodes, _ = f.children(n)
	nodes["Part"].addRemoteRef(&ua.ReferenceDescription{ReferenceTypeID: ua.NewNumericNodeID(0, id.HasComponent),
		NodeID: ua.NewExpandedNodeID(ua.NewNumericNodeID(0, 1), "", 1)})
	nodes["Part"].addRemoteRef(&ua.ReferenceDescription{ReferenceTypeID: ua.NewNumericNodeID(0, id.HasDescription),
		NodeID: ua.NewExpandedNodeID(ua.NewNumericNodeID(0, 2), "", 1)})
	require.Equal(t, ua.StatusOK, del(n))
	require.NotNil(t, f.srv.Node(nodes["Part"].ID()))
	require.Nil(t, f.srv.Node(nodes["Setpoint"].ID()))

	// What the user may not delete stays.
	n, _ = f.addOf(t, "denied", f.base)
	nodes, _ = f.children(n)
	// So does the Reference from a Node that the user may not change.
	f.srv.cfg.accessController = deleteOnly{n.ID()}
	require.Equal(t, ua.StatusUncertainReferenceNotDeleted, del(n))
	require.Nil(t, f.srv.Node(n.ID()))
	require.NotNil(t, f.srv.Node(nodes["Setpoint"].ID()))
}

// deleteOnly lets clients change one Node.
type deleteOnly struct{ n *ua.NodeID }

func (deleteOnly) CheckRead(context.Context, *Session, *ua.NodeID) ua.StatusCode { return ua.StatusOK }
func (d deleteOnly) CheckWrite(_ context.Context, _ *Session, n *ua.NodeID) ua.StatusCode {
	if n.Equal(d.n) {
		return ua.StatusOK
	}
	return ua.StatusBadUserAccessDenied
}
func (deleteOnly) CheckBrowse(context.Context, *Session, *ua.NodeID) ua.StatusCode {
	return ua.StatusOK
}
func (deleteOnly) CheckCall(context.Context, *Session, *ua.NodeID) ua.StatusCode { return ua.StatusOK }

// TestAddNodes_ReadableValues: a Node begins with the Value of its VariableType or
// InstanceDeclaration where the user may read it there (Part 3 §8.55, Read).
func TestAddNodes_ReadableValues(t *testing.T) {
	for name, tc := range map[string]struct {
		set  func(f *endsFixture, n *Node)
		kept bool
	}{
		"readable": {set: func(f *endsFixture, n *Node) {
			grantOnly(f.t, n, ua.RoleOperator, ua.PermissionTypeBrowse|ua.PermissionTypeRead)
		}, kept: true},
		"open":             {set: func(*endsFixture, *Node) {}, kept: true},
		"role permissions": {set: func(f *endsFixture, n *Node) { grantOnly(f.t, n, ua.RoleOperator, ua.PermissionTypeBrowse) }},
		"restrictions":     {set: func(f *endsFixture, n *Node) { f.restrict(n, ua.AccessRestrictionTypeSigningRequired) }},
		"access controller": {set: func(f *endsFixture, n *Node) {
			f.srv.cfg.accessController = unreadable{n.ID()}
		}},
		"access level": {set: func(f *endsFixture, n *Node) {
			require.NoError(f.t, n.SetAttribute(ua.AttributeIDUserAccessLevel, DataValueFromValue(byte(ua.AccessLevelTypeCurrentWrite))))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newEndsFixture(t)
			nodes := &instanceFixture{addNodesFixture: &addNodesFixture{srv: f.srv, ns: f.mine.ns.(*NodeNameSpace)}}
			ns0 := func(i uint32) *Node { return f.srv.Node(ua.NewNumericNodeID(0, i)) }
			add := func(name string, class ua.NodeClass, typ *Node, attributes any) *Node {
				t.Helper()
				nid := ua.NewStringNodeID(f.mine.ID().Namespace(), name)
				item := &ua.AddNodesItem{ParentNodeID: ua.NewExpandedNodeID(f.mine.ID(), "", 0), ReferenceTypeID: ua.NewNumericNodeID(0, id.HasComponent),
					RequestedNewNodeID: ua.NewExpandedNodeID(nid, "", 0), BrowseName: &ua.QualifiedName{NamespaceIndex: nid.Namespace(), Name: name},
					NodeClass: class, TypeDefinition: ua.NewExpandedNodeID(typ.ID(), "", 0)}
				if attributes != nil {
					item.NodeAttributes = ua.NewExtensionObject(attributes)
				}
				resp, err := f.svc.AddNodes(context.Background(), nil, &ua.AddNodesRequest{RequestHeader: f.hdr, NodesToAdd: []*ua.AddNodesItem{item}}, 1)
				require.NoError(t, err)
				require.Equal(t, ua.StatusOK, resp.(*ua.AddNodesResponse).Results[0].StatusCode)
				return f.srv.Node(nid)
			}
			want := func(n *Node) {
				t.Helper()
				if tc.kept {
					require.Equal(t, int32(7), nodes.read(t, n, ua.AttributeIDValue))
				} else {
					require.Nil(t, nodes.read(t, n, ua.AttributeIDValue))
				}
			}

			// The Value of a VariableType.
			vt := NewVariableNode(ua.NewStringNodeID(f.mine.ID().Namespace(), "VT"), "VT", int32(7))
			vt.SetNodeClass(ua.NodeClassVariableType)
			nodes.ns.AddNode(vt)
			ns0(id.BaseDataVariableType).AddRef(vt, id.HasSubtype, true)
			tc.set(f, vt)
			want(add("variable", ua.NodeClassVariable, vt, nil))
			// The Value of the item is the one of the user.
			own := add("own", ua.NodeClassVariable, vt, &ua.VariableAttributes{SpecifiedAttributes: uint32(ua.NodeAttributesMaskValue), Value: ua.MustVariant(int32(3))})
			require.Equal(t, int32(3), nodes.read(t, own, ua.AttributeIDValue))

			// The Value of an InstanceDeclaration, also below another one.
			ot := nodes.objectType("OT", ns0(id.BaseObjectType))
			top := nodes.declare(ot, ns0(id.FolderType), "OT/Top", "Top", ua.NodeClassObject, id.HasComponent, id.ModellingRuleMandatory)
			value := nodes.declare(top, ns0(id.BaseDataVariableType), "OT/Top/Value", "Value", ua.NodeClassVariable, id.HasComponent, id.ModellingRuleMandatory)
			tc.set(f, value)
			children, _ := nodes.children(add("object", ua.NodeClassObject, ot, nil))
			children, _ = nodes.children(children["Top"])
			// The copy has the rights of the InstanceDeclaration.
			want(children["Value"])
		})
	}
}

// unreadable refuses the Value of one Node.
type unreadable struct{ nid *ua.NodeID }

func (u unreadable) CheckRead(_ context.Context, _ *Session, nid *ua.NodeID) ua.StatusCode {
	if u.nid.Equal(nid) {
		return ua.StatusBadUserAccessDenied
	}
	return ua.StatusOK
}

func (unreadable) CheckWrite(context.Context, *Session, *ua.NodeID) ua.StatusCode { return ua.StatusOK }

func (unreadable) CheckBrowse(context.Context, *Session, *ua.NodeID) ua.StatusCode {
	return ua.StatusOK
}

func (unreadable) CheckCall(context.Context, *Session, *ua.NodeID) ua.StatusCode {
	return ua.StatusOK
}
