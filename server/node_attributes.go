// SPDX-License-Identifier: MIT

package server

import (
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// The NodeAttributes of AddNodes (Part 4 §7.24).

// nodeAttribute is an Attribute that an AddNodesItem specifies.
type nodeAttribute struct {
	id    ua.AttributeID
	value *ua.Variant
}

// baseNodeAttributes are the Attributes of all NodeClasses that AddNodes may
// set. RolePermissions and AccessRestrictions are none: a Client sets them with
// Write, which needs the permission for it (Part 3 §8.55).
const baseNodeAttributes = ua.NodeAttributesMaskDisplayName | ua.NodeAttributesMaskDescription |
	ua.NodeAttributesMaskWriteMask | ua.NodeAttributesMaskUserWriteMask

// classNodeAttributes are the other Attributes of a NodeClass that AddNodes may
// set (Part 4 §7.24.2 to §7.24.9).
var classNodeAttributes = map[ua.NodeClass]ua.NodeAttributesMask{
	ua.NodeClassObject: ua.NodeAttributesMaskEventNotifier,
	ua.NodeClassVariable: ua.NodeAttributesMaskValue | ua.NodeAttributesMaskDataType | ua.NodeAttributesMaskValueRank |
		ua.NodeAttributesMaskArrayDimensions | ua.NodeAttributesMaskAccessLevel | ua.NodeAttributesMaskUserAccessLevel |
		ua.NodeAttributesMaskMinimumSamplingInterval | ua.NodeAttributesMaskHistorizing,
	ua.NodeClassMethod:     ua.NodeAttributesMaskExecutable | ua.NodeAttributesMaskUserExecutable,
	ua.NodeClassObjectType: ua.NodeAttributesMaskIsAbstract,
	ua.NodeClassVariableType: ua.NodeAttributesMaskValue | ua.NodeAttributesMaskDataType | ua.NodeAttributesMaskValueRank |
		ua.NodeAttributesMaskArrayDimensions | ua.NodeAttributesMaskIsAbstract,
	ua.NodeClassReferenceType: ua.NodeAttributesMaskIsAbstract | ua.NodeAttributesMaskSymmetric | ua.NodeAttributesMaskInverseName,
	ua.NodeClassDataType:      ua.NodeAttributesMaskIsAbstract | ua.NodeAttributesMaskDataTypeDefinition,
	ua.NodeClassView:          ua.NodeAttributesMaskContainsNoLoops | ua.NodeAttributesMaskEventNotifier,
}

// nodeAttributes returns the Attributes that item specifies: "a field shall be
// ignored if the corresponding bit is set to 0" (Part 4 §7.24.2). It returns
// false for Attributes that "are not valid for the node class" (§5.8.2.4).
func nodeAttributes(item *ua.AddNodesItem) ([]nodeAttribute, bool) {
	if item.NodeAttributes == nil || item.NodeAttributes.Value == nil {
		return nil, true
	}
	var out []nodeAttribute
	var mask ua.NodeAttributesMask
	add := func(m ua.NodeAttributesMask, attr ua.AttributeID, v any) {
		if mask&m != 0 {
			out = append(out, nodeAttribute{attr, ua.MustVariant(v)})
		}
	}
	text := func(m ua.NodeAttributesMask, attr ua.AttributeID, t *ua.LocalizedText) {
		if t != nil {
			add(m, attr, t)
		}
	}
	base := func(specified uint32, name, description *ua.LocalizedText, writeMask, userWriteMask uint32) {
		mask = ua.NodeAttributesMask(specified)
		text(ua.NodeAttributesMaskDisplayName, ua.AttributeIDDisplayName, name)
		text(ua.NodeAttributesMaskDescription, ua.AttributeIDDescription, description)
		add(ua.NodeAttributesMaskWriteMask, ua.AttributeIDWriteMask, writeMask)
		add(ua.NodeAttributesMaskUserWriteMask, ua.AttributeIDUserWriteMask, userWriteMask)
	}
	// value adds the Value, DataType and shape of a Variable or VariableType.
	// "If an Attribute value is null, the Server shall use the default values"
	// (Part 4 §5.8.2.2).
	value := func(v *ua.Variant, dataType *ua.NodeID, rank int32, dims []uint32) {
		if mask&ua.NodeAttributesMaskValue != 0 && v != nil && v.Value() != nil {
			out = append(out, nodeAttribute{ua.AttributeIDValue, v})
		}
		if !isNullNodeID(dataType) {
			add(ua.NodeAttributesMaskDataType, ua.AttributeIDDataType, dataType)
		}
		add(ua.NodeAttributesMaskValueRank, ua.AttributeIDValueRank, rank)
		if dims != nil {
			add(ua.NodeAttributesMaskArrayDimensions, ua.AttributeIDArrayDimensions, dims)
		}
	}
	var class ua.NodeClass
	switch a := item.NodeAttributes.Value.(type) {
	case *ua.ObjectAttributes:
		class = ua.NodeClassObject
		base(a.SpecifiedAttributes, a.DisplayName, a.Description, a.WriteMask, a.UserWriteMask)
		add(ua.NodeAttributesMaskEventNotifier, ua.AttributeIDEventNotifier, a.EventNotifier)
	case *ua.VariableAttributes:
		class = ua.NodeClassVariable
		specified := a.SpecifiedAttributes
		if specified == 0 {
			// A mask of zero is read as "everything in the structure is
			// meant": open62541's client API leaves the mask unset while
			// filling in the attributes, and VariableAttributes that specify
			// nothing are otherwise meaningless.
			specified = uint32(ua.NodeAttributesMaskAll)
		}
		base(specified, a.DisplayName, a.Description, a.WriteMask, a.UserWriteMask)
		value(a.Value, a.DataType, a.ValueRank, a.ArrayDimensions)
		add(ua.NodeAttributesMaskAccessLevel, ua.AttributeIDAccessLevel, a.AccessLevel)
		add(ua.NodeAttributesMaskUserAccessLevel, ua.AttributeIDUserAccessLevel, a.UserAccessLevel)
		add(ua.NodeAttributesMaskMinimumSamplingInterval, ua.AttributeIDMinimumSamplingInterval, a.MinimumSamplingInterval)
		add(ua.NodeAttributesMaskHistorizing, ua.AttributeIDHistorizing, a.Historizing)
	case *ua.MethodAttributes:
		class = ua.NodeClassMethod
		base(a.SpecifiedAttributes, a.DisplayName, a.Description, a.WriteMask, a.UserWriteMask)
		add(ua.NodeAttributesMaskExecutable, ua.AttributeIDExecutable, a.Executable)
		add(ua.NodeAttributesMaskUserExecutable, ua.AttributeIDUserExecutable, a.UserExecutable)
	case *ua.ObjectTypeAttributes:
		class = ua.NodeClassObjectType
		base(a.SpecifiedAttributes, a.DisplayName, a.Description, a.WriteMask, a.UserWriteMask)
		add(ua.NodeAttributesMaskIsAbstract, ua.AttributeIDIsAbstract, a.IsAbstract)
	case *ua.VariableTypeAttributes:
		class = ua.NodeClassVariableType
		base(a.SpecifiedAttributes, a.DisplayName, a.Description, a.WriteMask, a.UserWriteMask)
		value(a.Value, a.DataType, a.ValueRank, a.ArrayDimensions)
		add(ua.NodeAttributesMaskIsAbstract, ua.AttributeIDIsAbstract, a.IsAbstract)
	case *ua.ReferenceTypeAttributes:
		class = ua.NodeClassReferenceType
		base(a.SpecifiedAttributes, a.DisplayName, a.Description, a.WriteMask, a.UserWriteMask)
		add(ua.NodeAttributesMaskIsAbstract, ua.AttributeIDIsAbstract, a.IsAbstract)
		add(ua.NodeAttributesMaskSymmetric, ua.AttributeIDSymmetric, a.Symmetric)
		text(ua.NodeAttributesMaskInverseName, ua.AttributeIDInverseName, a.InverseName)
	case *ua.DataTypeAttributes:
		class = ua.NodeClassDataType
		base(a.SpecifiedAttributes, a.DisplayName, a.Description, a.WriteMask, a.UserWriteMask)
		add(ua.NodeAttributesMaskIsAbstract, ua.AttributeIDIsAbstract, a.IsAbstract)
	case *ua.ViewAttributes:
		class = ua.NodeClassView
		base(a.SpecifiedAttributes, a.DisplayName, a.Description, a.WriteMask, a.UserWriteMask)
		add(ua.NodeAttributesMaskContainsNoLoops, ua.AttributeIDContainsNoLoops, a.ContainsNoLoops)
		add(ua.NodeAttributesMaskEventNotifier, ua.AttributeIDEventNotifier, a.EventNotifier)
	case *ua.GenericAttributes:
		class = item.NodeClass
		base(a.SpecifiedAttributes, a.DisplayName, a.Description, a.WriteMask, a.UserWriteMask)
		// "AttributeIds shall be unique in the list and shall not repeat the
		// common Attributes in the structure" (Part 4 §7.24.10).
		seen := baseNodeAttributes
		for _, v := range a.AttributeValues {
			if v == nil || v.Value == nil {
				return nil, false
			}
			bit := ua.NodeAttributesMask(attributeWriteBits[v.AttributeID])
			if v.AttributeID == ua.AttributeIDValue {
				bit = ua.NodeAttributesMaskValue
			} else if !attributeValueTypeOK(v.AttributeID, &ua.DataValue{Value: v.Value}) {
				return nil, false
			}
			if classNodeAttributes[class]&bit == 0 || seen&bit != 0 {
				return nil, false
			}
			seen |= bit
			out = append(out, nodeAttribute{v.AttributeID, v.Value})
		}
	}
	if class != item.NodeClass {
		return nil, false
	}
	for _, a := range out {
		// The reserved bits "Shall always be zero" (Part 3 §8.59).
		if a.id == ua.AttributeIDEventNotifier && eventNotifierBits(&ua.DataValue{Value: a.value})&^eventNotifierMask != 0 {
			return nil, false
		}
	}
	return out, true
}

// newNode returns the Node of an AddNodesItem, with the Attributes that it
// specifies. For the others of a Variable "the Server shall use the default
// values from the TypeDefinitionNode" typ (Part 4 §5.8.2.2), where the
// VariableType has them, otherwise defaults of its own. initialOf returns the Value of
// typ that it may begin with.
func newNode(nid *ua.NodeID, item *ua.AddNodesItem, typ *Node, attributes []nodeAttribute, initialOf func(*Node) ValueFunc) *Node {
	name := item.BrowseName.Name
	var initial any
	for _, a := range attributes {
		if a.id == ua.AttributeIDValue {
			initial = a.value
		}
	}
	var n *Node
	if item.NodeClass == ua.NodeClassVariable {
		if v := initialOf(typ); initial == nil && v != nil {
			initial = v().Value
		}
		n = NewVariableNode(nid, name, initial)
		if dv := typ.getAttr(ua.AttributeIDDataType); dv != nil {
			n.setAttr(ua.AttributeIDDataType, dv)
		}
		if dv := typ.getAttr(ua.AttributeIDValueRank); dv != nil {
			n.setAttr(ua.AttributeIDValueRank, dv)
			n.setAttr(ua.AttributeIDArrayDimensions, typ.getAttr(ua.AttributeIDArrayDimensions))
		}
	} else {
		n = NewFolderNode(nid, name)
		n.SetNodeClass(item.NodeClass)
	}
	// The BrowseName the client asked for, in its namespace.
	n.setAttr(ua.AttributeIDBrowseName, DataValueFromValue(&ua.QualifiedName{NamespaceIndex: item.BrowseName.NamespaceIndex, Name: name}))
	for attr, v := range mandatoryAttributes[item.NodeClass] {
		n.setAttr(attr, DataValueFromValue(v))
	}
	for _, a := range attributes {
		v := a.value.Value()
		if a.id == ua.AttributeIDValue {
			if item.NodeClass == ua.NodeClassVariableType {
				dv := DataValueFromValue(a.value)
				n.setValueFuncLocked(func() *ua.DataValue { return dv }, n.appVal)
			}
			continue
		}
		if t, ok := v.(*ua.LocalizedText); ok {
			// Without the encoding mask the text is not put on the wire.
			text := *t
			text.UpdateMask()
			v = &text
		}
		n.setAttr(a.id, DataValueFromValue(v))
	}
	return n
}

// mandatoryAttributes are the Attributes that Nodes of a NodeClass shall have
// (Part 3 §5.3 to §5.8) and their defaults.
var mandatoryAttributes = map[ua.NodeClass]map[ua.AttributeID]any{
	ua.NodeClassMethod:     {ua.AttributeIDExecutable: true, ua.AttributeIDUserExecutable: true},
	ua.NodeClassObjectType: {ua.AttributeIDIsAbstract: false},
	ua.NodeClassVariableType: {
		ua.AttributeIDIsAbstract: false, ua.AttributeIDValueRank: valueRankAny,
		ua.AttributeIDDataType: ua.NewNumericNodeID(0, id.BaseDataType),
	},
	ua.NodeClassReferenceType: {ua.AttributeIDIsAbstract: false, ua.AttributeIDSymmetric: false},
	ua.NodeClassDataType:      {ua.AttributeIDIsAbstract: false},
	ua.NodeClassView:          {ua.AttributeIDContainsNoLoops: false},
}
