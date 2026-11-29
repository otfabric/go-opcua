// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// addNodesFixture is a server with Node Management enabled.
type addNodesFixture struct {
	srv *Server
	ns  *NodeNameSpace
	obj *Node
	svc *NodeManagementService
}

func newAddNodesFixture(t *testing.T) *addNodesFixture {
	t.Helper()
	srv := newTestServer()
	ns, obj := addTestNamespace(srv)
	srv.cfg.nodeManagement = true
	return &addNodesFixture{srv: srv, ns: ns, obj: obj, svc: &NodeManagementService{srv: srv}}
}

// add adds the Node name of class below obj, as change wants it.
func (f *addNodesFixture) add(t *testing.T, name string, class ua.NodeClass, attributes any, change func(*ua.AddNodesItem)) (*Node, ua.StatusCode) {
	t.Helper()
	nid := ua.NewStringNodeID(f.ns.ID(), name)
	item := &ua.AddNodesItem{
		ParentNodeID: ua.NewExpandedNodeID(f.obj.ID(), "", 0), ReferenceTypeID: ua.NewNumericNodeID(0, id.Organizes),
		RequestedNewNodeID: ua.NewExpandedNodeID(nid, "", 0), BrowseName: &ua.QualifiedName{NamespaceIndex: f.ns.ID(), Name: name}, NodeClass: class,
	}
	// "in which case it shall be provided" (Part 4 §5.8.2.2).
	if class == ua.NodeClassObject {
		item.TypeDefinition = ua.NewNumericExpandedNodeID(0, id.BaseObjectType)
	}
	if class == ua.NodeClassVariable {
		item.TypeDefinition = ua.NewNumericExpandedNodeID(0, id.BaseDataVariableType)
	}
	if attributes != nil {
		item.NodeAttributes = ua.NewExtensionObject(attributes)
	}
	if change != nil {
		change(item)
	}
	resp, err := f.svc.AddNodes(context.Background(), nil, &ua.AddNodesRequest{RequestHeader: reqHeader(), NodesToAdd: []*ua.AddNodesItem{item}}, 1)
	require.NoError(t, err)
	st := resp.(*ua.AddNodesResponse).Results[0].StatusCode
	return f.srv.Node(nid), st
}

// read reads an Attribute as Read does.
func (f *addNodesFixture) read(t *testing.T, n *Node, attr ua.AttributeID) any {
	t.Helper()
	dv := f.ns.Attribute(n.ID(), attr)
	if dv == nil || dv.Value == nil || dv.Status != ua.StatusOK {
		return nil
	}
	return dv.Value.Value()
}

// The NodeAttributes that an AddNodesItem specifies are those of the Node (Part
// 4 §7.24).
func TestAddNodes_Attributes(t *testing.T) {
	f := newAddNodesFixture(t)
	name, description := &ua.LocalizedText{Text: "display"}, &ua.LocalizedText{Text: "description"}
	const base = uint32(baseNodeAttributes)
	all := func(class ua.NodeClass) uint32 { return base | uint32(classNodeAttributes[class]) }
	dataType := ua.NewNumericNodeID(0, id.Double)
	double := func(n *Node) { require.True(t, n.DataType().NodeID.Equal(dataType)) }
	for _, tc := range []struct {
		name  string
		class ua.NodeClass
		attrs any
		want  map[ua.AttributeID]any
		check func(*Node)
	}{
		{"object", ua.NodeClassObject, &ua.ObjectAttributes{SpecifiedAttributes: all(ua.NodeClassObject), DisplayName: name, Description: description, WriteMask: 3, UserWriteMask: 1, EventNotifier: 1},
			map[ua.AttributeID]any{ua.AttributeIDEventNotifier: byte(1)}, nil},
		{"variable", ua.NodeClassVariable, &ua.VariableAttributes{SpecifiedAttributes: all(ua.NodeClassVariable), DisplayName: name, Description: description, WriteMask: 3, UserWriteMask: 1,
			Value: ua.MustVariant([]float64{1.5, 2}), DataType: dataType, ValueRank: 1, ArrayDimensions: []uint32{2}, AccessLevel: 3, UserAccessLevel: 1, MinimumSamplingInterval: 7, Historizing: true},
			map[ua.AttributeID]any{ua.AttributeIDValue: []float64{1.5, 2}, ua.AttributeIDValueRank: int32(1), ua.AttributeIDArrayDimensions: []uint32{2}, ua.AttributeIDAccessLevel: byte(3),
				ua.AttributeIDUserAccessLevel: byte(1), ua.AttributeIDMinimumSamplingInterval: float64(7), ua.AttributeIDHistorizing: true}, double},
		{"method", ua.NodeClassMethod, &ua.MethodAttributes{SpecifiedAttributes: all(ua.NodeClassMethod), DisplayName: name, Description: description, WriteMask: 3, UserWriteMask: 1, Executable: true},
			map[ua.AttributeID]any{ua.AttributeIDExecutable: true, ua.AttributeIDUserExecutable: false}, nil},
		{"objecttype", ua.NodeClassObjectType, &ua.ObjectTypeAttributes{SpecifiedAttributes: all(ua.NodeClassObjectType), DisplayName: name, Description: description, WriteMask: 3, UserWriteMask: 1, IsAbstract: true},
			map[ua.AttributeID]any{ua.AttributeIDIsAbstract: true}, nil},
		{"variabletype", ua.NodeClassVariableType, &ua.VariableTypeAttributes{SpecifiedAttributes: all(ua.NodeClassVariableType), DisplayName: name, Description: description, WriteMask: 3, UserWriteMask: 1,
			Value: ua.MustVariant([]float64{1.5}), DataType: dataType, ValueRank: 1, ArrayDimensions: []uint32{1}, IsAbstract: true},
			map[ua.AttributeID]any{ua.AttributeIDValue: []float64{1.5}, ua.AttributeIDValueRank: int32(1), ua.AttributeIDArrayDimensions: []uint32{1}, ua.AttributeIDIsAbstract: true}, double},
		{"referencetype", ua.NodeClassReferenceType, &ua.ReferenceTypeAttributes{SpecifiedAttributes: all(ua.NodeClassReferenceType), DisplayName: name, Description: description, WriteMask: 3, UserWriteMask: 1,
			IsAbstract: true, Symmetric: true, InverseName: &ua.LocalizedText{Text: "inverse"}},
			map[ua.AttributeID]any{ua.AttributeIDIsAbstract: true, ua.AttributeIDSymmetric: true, ua.AttributeIDInverseName: &ua.LocalizedText{EncodingMask: ua.LocalizedTextText, Text: "inverse"}}, nil},
		{"datatype", ua.NodeClassDataType, &ua.DataTypeAttributes{SpecifiedAttributes: all(ua.NodeClassDataType), DisplayName: name, Description: description, WriteMask: 3, UserWriteMask: 1, IsAbstract: true},
			map[ua.AttributeID]any{ua.AttributeIDIsAbstract: true}, nil},
		{"view", ua.NodeClassView, &ua.ViewAttributes{SpecifiedAttributes: all(ua.NodeClassView), DisplayName: name, Description: description, WriteMask: 3, UserWriteMask: 1, ContainsNoLoops: true, EventNotifier: 1},
			map[ua.AttributeID]any{ua.AttributeIDContainsNoLoops: true, ua.AttributeIDEventNotifier: byte(1)}, nil},
		{"generic", ua.NodeClassVariable, &ua.GenericAttributes{SpecifiedAttributes: base, DisplayName: name, Description: description, WriteMask: 3, UserWriteMask: 1,
			AttributeValues: []*ua.GenericAttributeValue{{AttributeID: ua.AttributeIDValue, Value: ua.MustVariant(2.5)}, {AttributeID: ua.AttributeIDHistorizing, Value: ua.MustVariant(true)},
				{AttributeID: ua.AttributeIDDataType, Value: ua.MustVariant(dataType)}}},
			map[ua.AttributeID]any{ua.AttributeIDValue: 2.5, ua.AttributeIDHistorizing: true}, double},
		{"genericmethod", ua.NodeClassMethod, &ua.GenericAttributes{SpecifiedAttributes: base, DisplayName: name, Description: description, WriteMask: 3, UserWriteMask: 1,
			AttributeValues: []*ua.GenericAttributeValue{{AttributeID: ua.AttributeIDExecutable, Value: ua.MustVariant(false)}}},
			map[ua.AttributeID]any{ua.AttributeIDExecutable: false, ua.AttributeIDUserExecutable: false}, nil},
	} {
		n, st := f.add(t, tc.name, tc.class, tc.attrs, nil)
		require.Equal(t, ua.StatusGood, st, tc.name)
		require.Equal(t, tc.class, n.NodeClass(), tc.name)
		tc.want[ua.AttributeIDDisplayName] = &ua.LocalizedText{EncodingMask: ua.LocalizedTextText, Text: "display"}
		tc.want[ua.AttributeIDDescription] = &ua.LocalizedText{EncodingMask: ua.LocalizedTextText, Text: "description"}
		tc.want[ua.AttributeIDWriteMask], tc.want[ua.AttributeIDUserWriteMask] = uint32(3), uint32(1)
		for attr, want := range tc.want {
			require.Equal(t, want, f.read(t, n, attr), "%s %v", tc.name, attr)
		}
		if tc.check != nil {
			tc.check(n)
		}
	}
	require.Equal(t, &ua.LocalizedText{Text: "display"}, name, "the request is not modified")
}

// "A field shall be ignored if the corresponding bit is set to 0" (Part 4
// §7.24.2): the server chooses, and for a null value it uses "the default
// values" (§5.8.2.2).
func TestAddNodes_AttributesNotSpecified(t *testing.T) {
	f := newAddNodesFixture(t)
	for class, want := range map[ua.NodeClass]map[ua.AttributeID]any{
		ua.NodeClassObject:        {ua.AttributeIDEventNotifier: byte(0), ua.AttributeIDExecutable: nil, ua.AttributeIDUserExecutable: nil},
		ua.NodeClassVariable:      {ua.AttributeIDHistorizing: false},
		ua.NodeClassMethod:        {ua.AttributeIDExecutable: true, ua.AttributeIDUserExecutable: true},
		ua.NodeClassObjectType:    {ua.AttributeIDIsAbstract: false},
		ua.NodeClassVariableType:  {ua.AttributeIDIsAbstract: false, ua.AttributeIDValueRank: valueRankAny},
		ua.NodeClassReferenceType: {ua.AttributeIDIsAbstract: false, ua.AttributeIDSymmetric: false},
		ua.NodeClassDataType:      {ua.AttributeIDIsAbstract: false},
		ua.NodeClassView:          {ua.AttributeIDContainsNoLoops: false, ua.AttributeIDEventNotifier: byte(0)},
	} {
		n, st := f.add(t, "plain"+class.String(), class, nil, nil)
		require.Equal(t, ua.StatusGood, st, class)
		for attr, v := range want {
			require.Equal(t, v, f.read(t, n, attr), "%v %v", class, attr)
		}
	}
	n, st := f.add(t, "ignored", ua.NodeClassObject, &ua.ObjectAttributes{DisplayName: &ua.LocalizedText{Text: "other"}, WriteMask: 5, EventNotifier: 1}, nil)
	require.Equal(t, ua.StatusGood, st)
	require.Equal(t, "ignored", n.DisplayName().Text)
	require.Nil(t, f.read(t, n, ua.AttributeIDWriteMask))
	n, st = f.add(t, "nulls", ua.NodeClassVariableType, &ua.VariableTypeAttributes{SpecifiedAttributes: uint32(ua.NodeAttributesMaskAll), Value: &ua.Variant{}, ValueRank: -1}, nil)
	require.Equal(t, ua.StatusGood, st)
	require.Equal(t, "nulls", n.DisplayName().Text)
	require.EqualValues(t, -1, f.read(t, n, ua.AttributeIDValueRank))
	require.Nil(t, f.read(t, n, ua.AttributeIDArrayDimensions))
	require.Nil(t, f.read(t, n, ua.AttributeIDValue))
}

// The NodeAttributes that "are not valid for the node class" (Part 4 §5.8.2.4).
func TestAddNodes_InvalidAttributes(t *testing.T) {
	f := newAddNodesFixture(t)
	generic := func(values ...*ua.GenericAttributeValue) *ua.GenericAttributes {
		return &ua.GenericAttributes{AttributeValues: values}
	}
	value := func(a ua.AttributeID, v any) *ua.GenericAttributeValue {
		return &ua.GenericAttributeValue{AttributeID: a, Value: ua.MustVariant(v)}
	}
	for name, attributes := range map[string]any{
		"of another class":  &ua.VariableAttributes{},
		"no NodeAttributes": &ua.Argument{},
		"reserved bits":     &ua.ObjectAttributes{SpecifiedAttributes: uint32(ua.NodeAttributesMaskEventNotifier), EventNotifier: 2},
		"null value":        generic(nil),
		"no value":          generic(&ua.GenericAttributeValue{AttributeID: ua.AttributeIDEventNotifier}),
		"another type":      generic(value(ua.AttributeIDEventNotifier, "1")),
		"not of the class":  generic(value(ua.AttributeIDExecutable, true)),
		"Value":             generic(value(ua.AttributeIDValue, int32(1))),
		"unknown Attribute": generic(value(99, int32(1))),
		"twice":             generic(value(ua.AttributeIDEventNotifier, byte(1)), value(ua.AttributeIDEventNotifier, byte(1))),
		"common Attribute":  generic(value(ua.AttributeIDDisplayName, &ua.LocalizedText{Text: "x"})),
		"RolePermissions":   generic(value(ua.AttributeIDRolePermissions, []*ua.ExtensionObject{})),
	} {
		n, st := f.add(t, name, ua.NodeClassObject, attributes, nil)
		require.Equal(t, ua.StatusBadNodeAttributesInvalid, st, name)
		require.Nil(t, n, name)
	}
}

// What AddNodes says of the Node (Part 4 §5.8.2.4).
func TestAddNodes_Invalid(t *testing.T) {
	f := newAddNodesFixture(t)
	abstract := NewFolderNode(ua.NewStringNodeID(f.ns.ID(), "abstract"), "abstract")
	abstract.SetNodeClass(ua.NodeClassReferenceType)
	abstract.setAttr(ua.AttributeIDIsAbstract, DataValueFromValue(true))
	f.ns.AddNode(abstract)
	abstract.addRef(f.srv.Node(ua.NewNumericNodeID(0, id.Organizes)), ua.NewNumericNodeID(0, id.HasSubtype), false)
	exp := func(n *ua.NodeID) *ua.ExpandedNodeID { return ua.NewExpandedNodeID(n, "", 0) }
	folderType, dataType := ua.NewNumericNodeID(0, id.FolderType), ua.NewNumericNodeID(0, id.BaseDataVariableType)
	for name, tc := range map[string]struct {
		class  ua.NodeClass
		change func(*ua.AddNodesItem)
		want   ua.StatusCode
	}{
		"no class":         {ua.NodeClassUnspecified, nil, ua.StatusBadNodeClassInvalid},
		"two classes":      {ua.NodeClassObject | ua.NodeClassVariable, nil, ua.StatusBadNodeClassInvalid},
		"no BrowseName":    {ua.NodeClassObject, func(i *ua.AddNodesItem) { i.BrowseName = nil }, ua.StatusBadBrowseNameInvalid},
		"empty BrowseName": {ua.NodeClassObject, func(i *ua.AddNodesItem) { i.BrowseName = &ua.QualifiedName{} }, ua.StatusBadBrowseNameInvalid},
		"unknown parent":   {ua.NodeClassObject, func(i *ua.AddNodesItem) { i.ParentNodeID = exp(ua.NewStringNodeID(f.ns.ID(), "gone")) }, ua.StatusBadParentNodeIDInvalid},
		"remote parent":    {ua.NodeClassObject, func(i *ua.AddNodesItem) { i.ParentNodeID = ua.NewExpandedNodeID(f.obj.ID(), "", 1) }, ua.StatusBadParentNodeIDInvalid},
		"remote Node": {ua.NodeClassObject, func(i *ua.AddNodesItem) {
			i.RequestedNewNodeID = ua.NewExpandedNodeID(ua.NewStringNodeID(1, "x"), "", 1)
		}, ua.StatusBadNodeIDRejected},
		"remote type":           {ua.NodeClassObject, func(i *ua.AddNodesItem) { i.TypeDefinition = ua.NewExpandedNodeID(folderType, "", 1) }, ua.StatusBadTypeDefinitionInvalid},
		"no ReferenceType":      {ua.NodeClassObject, func(i *ua.AddNodesItem) { i.ReferenceTypeID = nil }, ua.StatusBadReferenceTypeIDInvalid},
		"no ReferenceType Node": {ua.NodeClassObject, func(i *ua.AddNodesItem) { i.ReferenceTypeID = f.obj.ID() }, ua.StatusBadReferenceTypeIDInvalid},
		"not hierarchical":      {ua.NodeClassObject, func(i *ua.AddNodesItem) { i.ReferenceTypeID = ua.NewNumericNodeID(0, id.GeneratesEvent) }, ua.StatusBadReferenceNotAllowed},
		"abstract":              {ua.NodeClassObject, func(i *ua.AddNodesItem) { i.ReferenceTypeID = abstract.ID() }, ua.StatusBadReferenceNotAllowed},
		"unknown type":          {ua.NodeClassObject, func(i *ua.AddNodesItem) { i.TypeDefinition = exp(ua.NewStringNodeID(f.ns.ID(), "gone")) }, ua.StatusBadTypeDefinitionInvalid},
		"type of Variables":     {ua.NodeClassObject, func(i *ua.AddNodesItem) { i.TypeDefinition = exp(dataType) }, ua.StatusBadTypeDefinitionInvalid},
		"type of Objects":       {ua.NodeClassVariable, func(i *ua.AddNodesItem) { i.TypeDefinition = exp(folderType) }, ua.StatusBadTypeDefinitionInvalid},
		"type of a Method":      {ua.NodeClassMethod, func(i *ua.AddNodesItem) { i.TypeDefinition = exp(folderType) }, ua.StatusBadTypeDefinitionInvalid},
	} {
		n, st := f.add(t, "invalid", tc.class, nil, tc.change)
		require.Equal(t, tc.want, st, name)
		require.Nil(t, n, name)
	}
}

// A Node is added with its TypeDefinition and a ReferenceType of any namespace,
// and the GeneralModelChangeEvent tells of both References (Part 5 §12.16).
func TestAddNodes_References(t *testing.T) {
	f := newAddNodesFixture(t)
	f.srv.cfg.addrSpace.nodeVersionOnAdd = true
	f.ns.AddNodeVersion(f.obj)
	typ, st := f.add(t, "Feeds", ua.NodeClassReferenceType, &ua.ReferenceTypeAttributes{}, func(i *ua.AddNodesItem) {
		i.ParentNodeID = ua.NewNumericExpandedNodeID(0, id.HasComponent)
		i.ReferenceTypeID = ua.NewNumericNodeID(0, id.HasSubtype)
	})
	require.Equal(t, ua.StatusGood, st)
	objectType, st := f.add(t, "PumpType", ua.NodeClassObjectType, nil, func(i *ua.AddNodesItem) {
		i.ParentNodeID = ua.NewNumericExpandedNodeID(0, id.BaseObjectType)
		i.ReferenceTypeID = ua.NewNumericNodeID(0, id.HasSubtype)
	})
	require.Equal(t, ua.StatusGood, st)

	rec := recordChanges(t, f.srv)
	n, st := f.add(t, "pump", ua.NodeClassObject, nil, func(i *ua.AddNodesItem) {
		i.ReferenceTypeID = typ.ID()
		i.TypeDefinition = ua.NewExpandedNodeID(objectType.ID(), "", 0)
	})
	require.Equal(t, ua.StatusGood, st)
	require.True(t, f.obj.hasRefTo(n.ID(), typ.ID(), true))
	require.True(t, n.hasRefTo(f.obj.ID(), typ.ID(), false))
	require.True(t, n.hasRefTo(objectType.ID(), ua.NewNumericNodeID(0, id.HasTypeDefinition), true))
	evs := rec.take(t)
	require.Len(t, evs, 1)
	require.Equal(t, map[string]ua.ModelChangeStructureVerbMask{
		n.ID().String():          ua.ModelChangeStructureVerbMaskNodeAdded | ua.ModelChangeStructureVerbMaskReferenceAdded,
		f.obj.ID().String():      ua.ModelChangeStructureVerbMaskReferenceAdded,
		objectType.ID().String(): ua.ModelChangeStructureVerbMaskReferenceAdded,
	}, verbsOf(evs[0].changes))

	// The description of the Reference has the BrowseName and the NodeClass of
	// the new Node and its TypeDefinition.
	res := f.ns.Browse(&ua.BrowseDescription{NodeID: f.obj.ID(), ReferenceTypeID: typ.ID(), ResultMask: uint32(ua.BrowseResultMaskAll)})
	require.Len(t, res.References, 1)
	require.Equal(t, "pump", res.References[0].BrowseName.Name)
	require.Equal(t, ua.NodeClassObject, res.References[0].NodeClass)
	require.True(t, res.References[0].TypeDefinition.NodeID.Equal(objectType.ID()))
}

// A View that AddNodes adds is one that Browse takes.
func TestAddNodes_View(t *testing.T) {
	f := newAddNodesFixture(t)
	view, st := f.add(t, "view", ua.NodeClassView, &ua.ViewAttributes{}, func(i *ua.AddNodesItem) {
		i.ParentNodeID = ua.NewNumericExpandedNodeID(0, id.ViewsFolder)
	})
	require.Equal(t, ua.StatusGood, st)
	got, st := f.srv.viewOf(context.Background(), nil, nil, &ua.ViewDescription{ViewID: view.ID()})
	require.Equal(t, ua.StatusOK, st)
	require.Equal(t, view.ID(), got)
}
