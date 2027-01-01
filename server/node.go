// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"maps"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/server/attrs"
	"github.com/otfabric/go-opcua/server/refs"
	"github.com/otfabric/go-opcua/ua"
)

type Attributes map[ua.AttributeID]*ua.DataValue

type References []*ua.ReferenceDescription

type ValueFunc func() *ua.DataValue

type AttrValue struct {
	Value           *ua.DataValue
	SourceTimestamp time.Time
}

func NewAttrValue(v *ua.DataValue) *AttrValue {
	return &AttrValue{Value: v}

}

// DataValueFromValue returns val as a DataValue: a DataValue or Variant as
// is, any other value in a new Variant. A Go int, which has no OPC UA type of
// its own, becomes an Int32, or an Int64 if it does not fit an Int32.
func DataValueFromValue(val any) *ua.DataValue {
	// if we already have a data value, just return it.
	switch v := val.(type) {
	case *ua.DataValue:
		return v
	case ua.DataValue:
		return &v
	case ua.Variant:
		return &ua.DataValue{
			EncodingMask:    ua.DataValueValue,
			Value:           &v,
			SourceTimestamp: time.Now(),
		}
	case *ua.Variant:
		return &ua.DataValue{
			EncodingMask:    ua.DataValueValue,
			Value:           v,
			SourceTimestamp: time.Now(),
		}
	case int:
		return &ua.DataValue{
			EncodingMask:    ua.DataValueValue,
			Value:           ua.MustVariant(intValue(v)),
			SourceTimestamp: time.Now(),
		}

	}

	v := ua.MustVariant(val)
	return &ua.DataValue{
		EncodingMask:    ua.DataValueValue,
		Value:           v,
		SourceTimestamp: time.Now(),
	}
}

type Node struct {
	// valueMu is reserved from the read of the Value to its write by a write
	// of a part of it, and by every other write of it (writeNodeValue).
	valueMu reservation

	mu   sync.RWMutex
	id   *ua.NodeID
	attr Attributes
	refs References
	// removedAt is where the last reference was removed from refs: a hint for
	// removeRefEnd, which may be past the end.
	removedAt int
	// remoteRefs are the References to Nodes of other servers that
	// AddReferences added (addRemoteRef).
	remoteRefs References
	val        ValueFunc
	// appVal says that the value function comes from the application and may
	// be slow: val is then boundedValue of it, which the library calls
	// anywhere, and appFn the function itself, which a request calls on its
	// own goroutine without the lock of the request (requestValueFunc).
	// Guarded by mu.
	appVal bool
	appFn  ValueFunc
	// logger is that of the server whose NodeNameSpace has n, for the
	// panics of its value function (boundedValue).
	logger atomic.Pointer[callback.Logger]

	// typeDef caches the target of the first forward HasTypeDefinition
	// reference (nil when there is none); valid only while typeDefKnown is
	// set. Appends to refs call noteRefAppended, every other change calls
	// invalidateTypeDef. Guarded by mu.
	typeDef      *ua.ExpandedNodeID
	typeDefKnown bool
	// defaultType says that the type definition is the one NewFolderNode or
	// NewVariableNode gave the node. Guarded by mu.
	defaultType bool

	// nodeVersion caches the NodeVersion Property of the node (nil when
	// it has none); valid only while nodeVersionKnown is set, kept like
	// typeDef. Guarded by mu.
	nodeVersion      *ua.NodeID
	nodeVersionKnown bool

	rolePermissions []*ua.RolePermissionType
	// noDefaultPermissions marks a node imported with HasNoPermissions:
	// the default RolePermissions of its namespace do not apply to it
	// (Part 6 §F.3). inheritRestrictions marks a node imported without
	// AccessRestrictions: those it has are the UANodeSet.xsd default,
	// and the DefaultAccessRestrictions of its namespace apply
	// (namespace_metadata.go). Set before the node is added.
	noDefaultPermissions bool
	inheritRestrictions  bool
	// minPermissions and minRestrictions are the RolePermissions and the
	// AccessRestrictions of the NodeSet that n comes from: "the minimum
	// requirements", which remain when those of n are removed (Part 6 §F.3).
	// Guarded by mu.
	minPermissions  []*ua.RolePermissionType
	minRestrictions ua.AccessRestrictionType
	// sessionRoles marks a Property whose Value is a list of
	// RolePermissions that Read reduces to the roles of the session
	// (DefaultUserRolePermissions, Part 3 §5.2.9). Set before the node
	// is added.
	sessionRoles bool

	// instances are the Nodes that AddNodes added beneath the Node, from its
	// TypeDefinition (addInstances), which DeleteNodes deletes with it.
	// Guarded by mu.
	instances []*Node

	// writer takes clients' Writes of the Value instead of the node
	// (SetValueWriter). Guarded by mu.
	writer ValueWriter

	// semanticValue is the Value the server last saw of a Property with
	// the SemanticChange bit or a Variable with the Constant bit, valid
	// while semanticSeen is set: the one set with SetAttribute or seen at a
	// ChangeNotification (sourceChange). Guarded by mu.
	semanticValue *ua.DataValue
	semanticSeen  bool

	ns NameSpace

	// incarnation is the number the NodeNameSpace gave n when it was added
	// (nodeIncarnations), set with the lock of the namespace held.
	incarnation atomic.Uint64
	// permGen is the generation of the attributes of n that decide about the
	// access to it (accessAttribute): decisions about n are bound to it.
	permGen atomic.Uint64

	// attrMu guards the map attr; mu does not always. It is a leaf: nothing
	// else is locked with it held.
	attrMu sync.RWMutex
}

// getAttr returns the stored attribute a, nil if there is none.
func (n *Node) getAttr(a ua.AttributeID) *ua.DataValue {
	n.attrMu.RLock()
	defer n.attrMu.RUnlock()
	return n.attr[a]
}

// setAttr stores the attribute a. One that decides about the access to n starts
// a new generation of them.
func (n *Node) setAttr(a ua.AttributeID, dv *ua.DataValue) {
	n.attrMu.Lock()
	defer n.attrMu.Unlock()
	n.attr[a] = dv
	if accessAttribute(a) {
		n.permissionsChanged()
	}
}

// cloneAttr returns a copy of the stored attributes.
func (n *Node) cloneAttr() Attributes {
	n.attrMu.RLock()
	defer n.attrMu.RUnlock()
	return maps.Clone(n.attr)
}

func NewNode(id *ua.NodeID, attr Attributes, refs References, val ValueFunc) *Node {
	n := &Node{id: id, attr: attr, refs: refs}
	n.setValueFuncLocked(val, val != nil)
	n.sanitize()
	return n
}

// NewFolderNode returns an Object node with the given name, whose one
// reference is the HasTypeDefinition to FolderType: "Each Object shall have
// exactly one type definition" (Part 3 §5.5.1). Another HasTypeDefinition that
// is added to it replaces this one, and another NodeClass ([Node.SetNodeClass])
// changes it: BaseDataVariableType for a Variable, none for other NodeClasses. Its BrowseName is in the namespace of nodeID.
func NewFolderNode(nodeID *ua.NodeID, name string) *Node {
	// The caller links a new folder into the address space with AddRef. It used to be created with a forward
	// HasComponent reference to the namespace's Objects folder (labelled with
	// the folder's own name). Every folder below Objects therefore pointed
	// back up at Objects, turning the hierarchy into a cycle that sent
	// recursive browses (e.g. the client's Node.Walk) into an endless loop.
	n := NewNode(
		nodeID,
		map[ua.AttributeID]*ua.DataValue{
			ua.AttributeIDNodeClass:     DataValueFromValue(uint32(ua.NodeClassObject)),
			ua.AttributeIDBrowseName:    DataValueFromValue(browseNameIn(nodeID, name)),
			ua.AttributeIDDisplayName:   DataValueFromValue(attrs.DisplayName(name, name)),
			ua.AttributeIDDescription:   DataValueFromValue(&ua.LocalizedText{}),
			ua.AttributeIDEventNotifier: DataValueFromValue(byte(0)), // EventNotifier is a Byte (Part 3 §5.5.1)
		},
		References{typeDefinitionRef(id.FolderType, "FolderType", ua.NodeClassObjectType)},
		nil,
	)
	n.defaultType = true
	return n
}

// typeDefinitionRef is the HasTypeDefinition reference to a type of namespace 0.
func typeDefinitionRef(typ uint32, name string, class ua.NodeClass) *ua.ReferenceDescription {
	return &ua.ReferenceDescription{
		ReferenceTypeID: ua.NewNumericNodeID(0, id.HasTypeDefinition),
		IsForward:       true,
		NodeID:          ua.NewNumericExpandedNodeID(0, typ),
		BrowseName:      &ua.QualifiedName{Name: name},
		DisplayName:     ua.NewLocalizedText(name),
		NodeClass:       class,
		TypeDefinition:  ua.NewTwoByteExpandedNodeID(0),
	}
}

// variableTypeRef is the HasTypeDefinition reference to BaseDataVariableType.
func variableTypeRef() *ua.ReferenceDescription {
	return typeDefinitionRef(id.BaseDataVariableType, "BaseDataVariableType", ua.NodeClassVariableType)
}

// NewVariableNode returns a Variable node with the given name and value, whose
// one reference is the HasTypeDefinition to BaseDataVariableType: "Each
// Variable shall have exactly one type definition" (Part 3 §5.6.2). A HasProperty
// reference that leads to it makes it a Property, whose type definition is
// PropertyType (§5.6.3, §7.8). A HasTypeDefinition that is added to it replaces
// either.
//
// value is the initial value (any type ua.NewVariant accepts, an int is an
// Int32, a *ua.Variant or *ua.DataValue as is) or a ValueFunc / func()
// *ua.DataValue called on every read.
//
// The BrowseName is in the namespace of nodeID. For a value the DataType
// attribute is the DataType of the value (Part 3 §5.6.2): the built-in type
// of the Variant (Double, String, ...), the DataType of a structure in
// namespace 0, Structure for other structures and BaseDataType for nil;
// ValueRank is Scalar (-1) for a scalar, the number of dimensions for an
// array (with ArrayDimensions 0, any length) and Any (-2) for nil. For a
// function the DataType is that of the value it returns, worked out on each
// read, and the ValueRank Any. Callers that want other attributes set them
// with SetAttribute, which overrides these.
func NewVariableNode(nodeID *ua.NodeID, name string, value any) *Node {
	attr := Attributes{
		ua.AttributeIDNodeClass:   DataValueFromValue(uint32(ua.NodeClassVariable)),
		ua.AttributeIDBrowseName:  DataValueFromValue(browseNameIn(nodeID, name)),
		ua.AttributeIDDisplayName: DataValueFromValue(attrs.DisplayName(name, name)),
		ua.AttributeIDDescription: DataValueFromValue(&ua.LocalizedText{}),
	}
	var val ValueFunc
	switch f := value.(type) {
	case ValueFunc:
		val = f
	case func() *ua.DataValue:
		val = f
	}
	app := val != nil
	switch {
	case app:
		// The DataType of a function is that of the value it returns,
		// worked out when it is read (see variableDataType).
		attr[ua.AttributeIDDataType] = DataValueFromValue(ua.NewNumericExpandedNodeID(0, id.VariableNode))
		attr[ua.AttributeIDValueRank] = DataValueFromValue(valueRankAny)
	default:
		val = func() *ua.DataValue {
			return DataValueFromValue(value)
		}
		v := variantOf(value)
		attr[ua.AttributeIDDataType] = DataValueFromValue(ua.NewExpandedNodeID(variantDataType(v), "", 0))
		rank, dims := variantValueRank(v)
		attr[ua.AttributeIDValueRank] = DataValueFromValue(rank)
		if dims != nil {
			attr[ua.AttributeIDArrayDimensions] = DataValueFromValue(dims)
		}
	}
	n := NewNode(nodeID, attr, References{variableTypeRef()}, nil)
	n.defaultType = true
	n.setValueFuncLocked(val, app)
	return n
}

// serverValue marks the value function of n as one of the server, which
// returns at once. It is called before n is added to a namespace.
func (n *Node) serverValue() *Node {
	if n.appVal {
		n.setValueFuncLocked(n.appFn, false)
	}
	return n
}

// setValueFuncLocked makes f the value function of n, one of the
// application if app: the library then calls it through boundedValue.
// mu must be held, or n not yet shared.
func (n *Node) setValueFuncLocked(f ValueFunc, app bool) {
	n.appVal, n.appFn, n.val = false, nil, f
	if app && f != nil {
		n.appVal, n.appFn, n.val = true, f, boundedValue(n, f)
	}
}

// requestValueFunc is valueFunc for a request, which calls a value function
// of the application on its own goroutine without the lock of the request
// (valueOutside, readBefore): the function itself, not boundedValue of it.
func (n *Node) requestValueFunc() (val ValueFunc, app bool) {
	n.mu.RLock()
	defer n.mu.RUnlock()
	if n.appVal && n.appFn != nil {
		return n.appFn, true
	}
	return n.val, false
}

// appValue tells whether the value function of n comes from the application.
func (n *Node) appValue() bool {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.appVal
}

func (n *Node) sanitize() {
	if n.attr == nil {
		n.attr = Attributes{}
	}
	if n.getAttr(ua.AttributeIDBrowseName) == nil {
		n.SetBrowseName("")
	}
	if n.getAttr(ua.AttributeIDDisplayName) == nil {
		n.SetDisplayName("", "")
	}
	if n.DisplayName().Text == "" {
		n.SetDisplayName(n.BrowseName().Name, "")
	}
	if perms, ok := parseRolePermissions(n.getAttr(ua.AttributeIDRolePermissions)); ok {
		n.rolePermissions = perms
	}
	if n.getAttr(ua.AttributeIDDescription) == nil {
		n.SetDescription("", "")
	}
	//if n.getAttr(ua.AttributeIDDataType) == nil {
	//n.setAttr(ua.AttributeIDDataType, ua.MustVariant(ua.NewTwoByteExpandedNodeID(0)))
	//}
}

func (n *Node) ID() *ua.NodeID {
	return n.id
}

func (n *Node) Value() *ua.DataValue {
	val, _ := n.valueFunc()
	return callValue(val)
}

// callValue is the Value val returns, nil for no val.
func callValue(val ValueFunc) *ua.DataValue {
	if val == nil {
		return nil
	}
	return val()
}

// storedValue is the Value of n when it is the server's, which returns it at
// once, and the same for every session; nil when the value function is the
// application's, the Value is reduced to the Roles of the session, or there is
// none.
func (n *Node) storedValue() *ua.DataValue {
	n.mu.RLock()
	val, app := n.val, n.appVal || n.sessionRoles
	n.mu.RUnlock()
	if app {
		return nil
	}
	return callValue(val)
}

// valueOutside is the Value of n for a request: a value function of the
// application is called without the lock of the request.
func valueOutside(ctx context.Context, n *Node) (dv *ua.DataValue) {
	val, app := n.requestValueFunc()
	if !app {
		return callValue(val)
	}
	outside(ctx, func(context.Context) { dv = val() })
	return dv
}

// valueOf is where a read or a write gets the Value of a Node: its value
// function (the zero valueOf); val, a value function taken before (pinned);
// only a value function of the server (own), nil for one of the application;
// or value, what the value function returned before (known), with read, the
// Value as the NameSpace had it then. It is passed by value, so that a
// request allocates nothing for it.
type valueOf struct {
	val                ValueFunc
	value, read        *ua.DataValue
	pinned, own, known bool
}

// of is the Value of n, as its value function returns it.
func (v valueOf) of(n *Node) *ua.DataValue {
	switch {
	case v.known:
		return v.value
	case v.pinned:
		return callValue(v.val)
	case v.own:
		val, app := n.valueFunc()
		if app {
			return nil
		}
		return callValue(val)
	}
	return n.Value()
}

// appOf is the applicationValue of n for a write that gets the Value before
// from v: it calls the value function of the application only for the zero
// valueOf.
func (v valueOf) appOf(n *Node) *ua.DataValue {
	switch {
	case v.known:
		if n.appValue() {
			return v.value
		}
		return nil
	case v.pinned, v.own:
		return nil
	}
	return n.applicationValue()
}

// noApplicationValue is the Value before of a write of the server that does
// not ask the application for its Value: a change is reported.
var noApplicationValue = valueOf{known: true}

// valueFunc is the value function of n, and whether it is the application's
// (appVal). SetAttribute replaces it while requests read the value (and,
// through it, the data type) of the node.
func (n *Node) valueFunc() (val ValueFunc, app bool) {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.val, n.appVal
}

// applicationValue is the Value of a node whose value function is the
// application's, nil for another. The function may be slow or use the node itself:
// it is not called with mu held.
func (n *Node) applicationValue() *ua.DataValue {
	if !n.appValue() {
		return nil
	}
	return n.Value()
}

// currentLocked is the Value of the node, app (applicationValue) if its value
// function is the application's. mu must be held.
func (n *Node) currentLocked(app *ua.DataValue) *ua.DataValue {
	if n.val == nil || n.appVal {
		return app
	}
	return n.val()
}

func (n *Node) attribute(id ua.AttributeID) (*AttrValue, error) {
	switch id {
	case ua.AttributeIDRolePermissions, ua.AttributeIDUserRolePermissions:
		// The node does not know the session: for UserRolePermissions it
		// returns all RolePermissions, and the Read service and the
		// monitored items reduce them to the roles of the session
		// (forSessionRoles, Part 3 §5.2.10).
		if len(n.rolePermissions) > 0 {
			extObjs := make([]*ua.ExtensionObject, len(n.rolePermissions))
			for i, rp := range n.rolePermissions {
				// NewExtensionObject fills in the TypeID and encoding mask;
				// without them the attribute cannot be encoded and the
				// whole Read response fails with BadEncodingError.
				extObjs[i] = ua.NewExtensionObject(rp)
			}
			v := ua.MustVariant(extObjs)
			return NewAttrValue(&ua.DataValue{
				EncodingMask: ua.DataValueValue,
				Value:        v,
			}), nil
		}
		return n.overridableRolePermissions(id)
	default:
		if v := n.getAttr(id); v != nil {
			return NewAttrValue(v), nil
		}
		return nil, ua.StatusBadAttributeIDInvalid
	}
}

func (n *Node) Attribute(id ua.AttributeID) (*AttrValue, error) {
	if id == ua.AttributeIDValue {
		return n.attributeValue(n.Value())
	}
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.attribute(id)
}

// attributeValue is Attribute of the Value val. The value function may be slow
// or use the node itself: it is not called with mu held.
func (n *Node) attributeValue(val *ua.DataValue) (*AttrValue, error) {
	if val != nil {
		return NewAttrValue(val), nil
	}
	if n.NodeClass() == ua.NodeClassVariable {
		// The Value is Mandatory for a Variable (Part 3 §5.6.2) and
		// Optional for a VariableType (§5.6.5). Bad_NoValue "is also
		// used if a Variable is created and no default value or no
		// initial value is available" (Part 4 Table 179).
		return nil, ua.StatusBadNoValue
	}
	return nil, ua.StatusBadAttributeIDInvalid
}

// SetAttribute sets an attribute of the node from server code. It does not
// apply the AccessLevel or WriteMask rules, which govern client access
// (the Write service and NodeNameSpace.SetAttribute check them). AccessLevel and
// UserAccessLevel are a Byte and AccessRestrictions is a UInt16 (Part 3 §5.6.2,
// §5.2.11): another type is Bad_TypeMismatch.
func (n *Node) SetAttribute(id ua.AttributeID, val *ua.DataValue) error {
	return n.setAttributeKnowing(id, val, valueOf{})
}

// setAttributeKnowing is SetAttribute, with the Value before from before
// (valueOf.appOf): the Write service reads that of an application's value
// function without its locks.
func (n *Node) setAttributeKnowing(id ua.AttributeID, val *ua.DataValue, before valueOf) error {
	change, err := n.setAttribute(id, val, before)
	if err == nil && accessAttribute(id) {
		n.permissionsChanged()
	}
	if err == nil && change != nil {
		change.report()
	}
	switch id {
	case ua.AttributeIDAccessRestrictions, ua.AttributeIDAccessLevel, ua.AttributeIDUserAccessLevel, ua.AttributeIDAccessLevelEx,
		ua.AttributeIDRolePermissions:
		if err != nil {
			break
		}
		// MonitoredItems report the change of the access rights (Part 4
		// §5.13.2.1).
		if s := n.server(); s != nil {
			s.notifyLater(n.ID())
			s.constantAdded(n)
		}
	case ua.AttributeIDBrowseName:
		if val == nil || val.Value == nil {
			break
		}
		if name, ok := val.Value.Value().(*ua.QualifiedName); ok {
			n.renameRefs(name)
		}
	default:
	}
	return err
}

// renameRefs gives the references to n its new BrowseName, which is that of a
// ReferenceDescription (Part 4 §7.29) and what a RelativePath is followed by
// (§7.30). They are those whose inverse n holds.
func (n *Node) renameRefs(name *ua.QualifiedName) {
	for _, r := range n.refsSnapshot() {
		if r == nil || r.NodeID == nil || r.NodeID.NodeID == nil || r.NodeID.ServerIndex != 0 {
			continue
		}
		if t := n.lookup(r.NodeID.NodeID); t != nil {
			t.renameRefsTo(n.ID(), name)
		}
	}
}

// renameRefsTo gives the references of n to the node to the BrowseName name.
// A ReferenceDescription may be in use: a renamed one is another.
func (n *Node) renameRefsTo(to *ua.NodeID, name *ua.QualifiedName) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for i, r := range n.refs {
		if r != nil && r.NodeID != nil && r.NodeID.ServerIndex == 0 && sameNodeID(r.NodeID.NodeID, to) {
			renamed := *r
			renamed.BrowseName = name
			n.refs[i] = &renamed
			n.nodeVersionKnown = false
		}
	}
}

// setAttribute is SetAttribute without the model and semantic change
// reports, which it returns for the caller to make once mu is released.
func (n *Node) setAttribute(id ua.AttributeID, val *ua.DataValue, before valueOf) (*attributeChange, error) {
	var app *ua.DataValue
	if id == ua.AttributeIDValue {
		app = before.appOf(n)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	change := n.attributeChange(id, val, app)
	switch id {
	case ua.AttributeIDValue:
		// AccessLevel and UserAccessLevel say how clients may access the
		// Value (Part 3 §5.6.2); the server itself updates the value of a
		// read-only Variable. Client writes reach the node through
		// NodeNameSpace.SetAttribute, which checks them.

		// Validate the data type if the node has a DataType attribute and
		// both old and new values carry a typed variant.
		if val != nil && val.Value != nil {
			if cur := n.currentLocked(app); cur != nil && cur.Value != nil {
				oldVal := cur.Value.Value()
				newVal := val.Value.Value()
				if oldVal != nil && newVal != nil && !sameType(oldVal, newVal) {
					return nil, ua.StatusBadTypeMismatch
				}
			}
		}

		n.setValueLocked(val)
		return change, nil
	case ua.AttributeIDRolePermissions:
		// "If the administrator wishes to remove overridden Permissions, an
		// empty array shall be written to this Attribute" (Part 3 §5.2.9).
		perms, ok := parseRolePermissions(val)
		if !ok {
			return nil, ua.StatusBadTypeMismatch
		}
		n.rolePermissions = perms
		return nil, nil
	case ua.AttributeIDAccessLevel, ua.AttributeIDUserAccessLevel:
		// An AccessLevelType, which is a Byte (Part 3 §5.6.2, §8.57).
		if val == nil || val.Value == nil {
			return nil, ua.StatusBadTypeMismatch
		}
		if _, ok := val.Value.Value().(byte); !ok {
			return nil, ua.StatusBadTypeMismatch
		}
		n.setAttr(id, val)
		return change, nil
	case ua.AttributeIDAccessRestrictions:
		// An AccessRestrictionType, which is a UInt16 (Part 3 §5.2.11, §8.56). A
		// null value is none: the default of the namespace applies.
		if val != nil && val.Value != nil {
			switch val.Value.Value().(type) {
			case uint16:
				n.inheritRestrictions = false
			case nil:
			default:
				return nil, ua.StatusBadTypeMismatch
			}
		}
		n.setAttr(id, val)
		return change, nil
	default:
		n.setAttr(id, val)
		return change, nil
	}
}

// sameType reports whether a and b, which are not nil, have the same Go type, or
// types of the same name.
func sameType(a, b any) bool {
	x, y := reflect.TypeOf(a), reflect.TypeOf(b)
	return x == y || x.String() == y.String()
}

// setOtherValue sets the Value to one of another type (takesOtherValue).
func (n *Node) setOtherValue(val *ua.DataValue, before valueOf) {
	app := before.appOf(n)
	n.mu.Lock()
	change := n.attributeChange(ua.AttributeIDValue, val, app)
	n.setValueLocked(val)
	n.mu.Unlock()
	if change != nil {
		change.report()
	}
}

func (n *Node) setValueLocked(val *ua.DataValue) {
	n.setValueFuncLocked(func() *ua.DataValue { return val }, false)
	n.semanticValue, n.semanticSeen = val, true
}

func (n *Node) BrowseName() *ua.QualifiedName {
	v := n.getAttr(ua.AttributeIDBrowseName)
	if v == nil || v.Value.Value() == nil {
		return &ua.QualifiedName{}
	}
	return v.Value.Value().(*ua.QualifiedName)
}

func (n *Node) SetBrowseName(s string) {
	name := &ua.QualifiedName{Name: s}
	n.setAttr(ua.AttributeIDBrowseName, DataValueFromValue(name))
	n.renameRefs(name)
}

func (n *Node) DisplayName() *ua.LocalizedText {
	v := n.getAttr(ua.AttributeIDDisplayName)
	if v == nil || v.Value.Value() == nil {
		return &ua.LocalizedText{}
	}
	// Work on a copy: the stored text is shared with readers (Browse,
	// Read) and must not be written to.
	val := *v.Value.Value().(*ua.LocalizedText)
	val.UpdateMask()
	return &val
}

func (n *Node) SetDisplayName(text, locale string) {
	lt := &ua.LocalizedText{Text: text, Locale: locale}
	lt.UpdateMask()
	n.setAttr(ua.AttributeIDDisplayName, DataValueFromValue(lt))
}

func (n *Node) Description() *ua.LocalizedText {
	v := n.getAttr(ua.AttributeIDDescription)
	if v == nil || v.Value.Value() == nil {
		return &ua.LocalizedText{}
	}
	return v.Value.Value().(*ua.LocalizedText)
}

func (n *Node) SetDescription(text, locale string) {
	lt := &ua.LocalizedText{Text: text, Locale: locale}
	// Without the encoding mask the text is not put on the wire and clients
	// read an empty description.
	lt.UpdateMask()
	n.setAttr(ua.AttributeIDDescription, DataValueFromValue(lt))
}

func (n *Node) DataType() *ua.ExpandedNodeID {
	if n == nil {
		callback.DefaultLogger().Warn("node is nil")
		return ua.NewTwoByteExpandedNodeID(0)
	}
	v := n.getAttr(ua.AttributeIDDataType)
	if v == nil || v.Value.Value() == nil {
		// if we have a type definition, return that?
		if td := n.typeDefinition(); td != nil {
			return td
		}
		return ua.NewTwoByteExpandedNodeID(0)
	}
	switch dt := v.Value.Value().(type) {
	case *ua.ExpandedNodeID:
		return dt
	case *ua.NodeID:
		// The DataType attribute is a NodeId (Part 3 §5.6.2).
		return ua.NewExpandedNodeID(dt, "", 0)
	default:
		return ua.NewTwoByteExpandedNodeID(0)
	}
}

// typeDefinition returns the target of the node's first forward
// HasTypeDefinition reference, or nil. AddRef asks this of its target for
// every reference it adds, so the answer is cached: scanning (or copying) the
// reference list each time made building the address space quadratic.
func (n *Node) typeDefinition() *ua.ExpandedNodeID {
	n.mu.RLock()
	if n.typeDefKnown {
		td := n.typeDef
		n.mu.RUnlock()
		return td
	}
	n.mu.RUnlock()

	n.mu.Lock()
	defer n.mu.Unlock()
	if n.typeDefKnown {
		return n.typeDef
	}
	n.typeDef = nil
	for _, r := range n.refs {
		if r == nil {
			continue
		}
		if r.ReferenceTypeID == nil {
			callback.DefaultLogger().Warn("reference type ID is nil")
			continue
		}
		if standardID(r.ReferenceTypeID) == id.HasTypeDefinition && r.IsForward {
			n.typeDef = r.NodeID
			break
		}
	}
	n.typeDefKnown = true
	return n.typeDef
}

// invalidateTypeDef drops the cached type definition. mu must be held.
func (n *Node) invalidateTypeDef() { n.typeDefKnown = false }

// noteRefAppended keeps the cached type definition current after ref was
// appended to refs: an append can only supply the first type definition, never
// change an existing one. mu must be held.
func (n *Node) noteRefAppended(ref *ua.ReferenceDescription) {
	n.noteSubtypeRef(ref)
	if n.nodeVersionKnown && n.nodeVersion == nil && isNodeVersionRef(ref) {
		n.nodeVersion = ref.NodeID.NodeID
	}
	if !n.typeDefKnown || n.typeDef != nil {
		return
	}
	if isTypeDefinitionRef(ref) {
		n.typeDef = ref.NodeID
	}
}

// dropDefaultType removes the type definition of NewFolderNode or
// NewVariableNode. mu must be held.
func (n *Node) dropDefaultType() {
	if !n.defaultType {
		return
	}
	n.defaultType = false
	n.refs = slices.DeleteFunc(n.refs, func(r *ua.ReferenceDescription) bool {
		return r != nil && isTypeDefinitionRef(r)
	})
	n.invalidateTypeDef()
}

// isTypeDefinitionRef reports whether ref leads to the type definition.
func isTypeDefinitionRef(ref *ua.ReferenceDescription) bool {
	return ref.IsForward && standardID(ref.ReferenceTypeID) == id.HasTypeDefinition
}

// setDefaultType replaces the type definition of NewFolderNode or
// NewVariableNode by ref. mu must be held.
func (n *Node) setDefaultType(ref *ua.ReferenceDescription) {
	if !n.defaultType {
		return
	}
	n.dropDefaultType()
	n.refs = append(n.refs, ref)
	n.defaultType = true
}

func (n *Node) SetNodeClass(nc ua.NodeClass) {
	old := n.NodeClass()
	n.setAttr(ua.AttributeIDNodeClass, DataValueFromValue(uint32(nc)))
	if nc != old {
		n.mu.Lock()
		switch nc {
		case ua.NodeClassVariable:
			n.setDefaultType(variableTypeRef())
		case ua.NodeClassObject:
			n.setDefaultType(typeDefinitionRef(id.BaseObjectType, "BaseObjectType", ua.NodeClassObjectType))
		default:
			n.dropDefaultType()
		}
		n.mu.Unlock()
	}
	n.server().noteView(n)
}

func (n *Node) NodeClass() ua.NodeClass {
	v := n.getAttr(ua.AttributeIDNodeClass)
	if v == nil || v.Value.Value() == nil {
		return ua.NodeClassObject
	}
	vi32, ok := v.Value.Value().(int32)
	if !ok {
		vui32, ok := v.Value.Value().(uint32)
		if !ok {
			return ua.NodeClassObject
		}
		return ua.NodeClass(int32(vui32))
	}
	return ua.NodeClass(vi32)

}

func (n *Node) AddObject(o *Node) *Node {
	nn := &Node{
		id:   o.id,
		attr: o.cloneAttr(),
		refs: o.refsSnapshot(),
		// The type definition is the one of o.
		defaultType: o.hasDefaultType(),
	}
	nn.copyAccess(o)
	if n.attr == nil {
		n.attr = Attributes{}
	}
	nn.SetNodeClass(ua.NodeClassObject)
	ref := refs.Organizes(nn.id, nn.BrowseName().Name, nn.DisplayName().Text, nn.DataType())
	ref.BrowseName = nn.BrowseName()
	n.mu.Lock()
	n.refs = append(n.refs, ref)
	n.noteRefAppended(ref)
	n.mu.Unlock()
	n.reportModelChange(ua.ModelChangeStructureVerbMaskReferenceAdded, n)
	return n.ns.AddNode(nn)
}

func (n *Node) AddVariable(o *Node) *Node {
	nn := &Node{
		id:   o.id,
		attr: o.cloneAttr(),
		refs: o.refsSnapshot(),
		// The type definition is the one of o; that of a folder is none of
		// a Variable.
		defaultType: o.hasDefaultType(),
		val:         o.val,
		// The value function is the one of o.
		appVal: o.appVal,
		appFn:  o.appFn,
	}
	nn.copyAccess(o)
	if n.attr == nil {
		n.attr = Attributes{}
	}
	nn.SetNodeClass(ua.NodeClassVariable)
	ref := refs.Organizes(nn.id, nn.BrowseName().Name, nn.DisplayName().Text, nn.DataType())
	ref.BrowseName = nn.BrowseName()
	n.mu.Lock()
	n.refs = append(n.refs, ref)
	n.noteRefAppended(ref)
	n.mu.Unlock()
	n.reportModelChange(ua.ModelChangeStructureVerbMaskReferenceAdded, n)
	return n.ns.AddNode(nn)
}

// copyAccess gives n, a copy of o that is not shared yet, the RolePermissions
// and the ValueWriter of o, and the DefaultAccessRestrictions of the
// namespace if o has those (Part 3 §5.2.9, §5.2.11). HasNoPermissions is one of
// the node of a NodeSet (Part 6 §F.3): the copy is subject to the
// DefaultRolePermissions of its namespace.
func (n *Node) copyAccess(o *Node) {
	o.mu.RLock()
	defer o.mu.RUnlock()
	n.rolePermissions, n.writer, n.inheritRestrictions = o.rolePermissions, o.writer, o.inheritRestrictions
	n.minPermissions, n.minRestrictions, n.sessionRoles = o.minPermissions, o.minRestrictions, o.sessionRoles
}

// hasDefaultType reports whether the type definition of n is that of
// NewFolderNode or NewVariableNode.
func (n *Node) hasDefaultType() bool {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.defaultType
}

type RefType int

const (
	RefTypeIDHasComponent = id.HasComponent
	RefTypeIDOrganizes    = id.Organizes
)

// AddRef adds a reference of type rt between n and o: n -rt-> o when forward,
// o -rt-> n otherwise. A Reference has a forward and an inverse direction
// and Browse returns either (Part 3 §7.1, Part 4 §5.9.2), so both ends
// record it: n gets the reference to o and o the opposite direction to n.
// Adding a reference both ends already hold (also from the other end, as
// parent.AddRef(child, rt, true) followed by child.AddRef(parent, rt, false))
// does not add it again.
//
// A node at either end that has a NodeVersion Property gets a new
// NodeVersion and a GeneralModelChangeEvent reports the reference
// (Part 3 §9.32; see [WithModelChangeEvents]).
func (n *Node) AddRef(o *Node, rt RefType, forward bool) {
	if n.addRef(o, ua.NewNumericNodeID(0, uint32(rt)), forward) {
		n.reportModelChange(ua.ModelChangeStructureVerbMaskReferenceAdded, n, o)
	}
}

// AddReference adds a reference of the ReferenceType refType, of any
// namespace, between n and o as AddRef does.
func (n *Node) AddReference(o *Node, refType *ua.NodeID, forward bool) {
	if n.addRef(o, refType, forward) {
		n.reportModelChange(ua.ModelChangeStructureVerbMaskReferenceAdded, n, o)
	}
}

// addRef is AddRef for a ReferenceType of any namespace. It reports whether
// it added the reference (false if both ends held it already).
func (n *Node) addRef(o *Node, typ *ua.NodeID, forward bool) bool {
	if n.holdsRef(o, typ, forward) {
		return false
	}
	// The references are built before taking the locks: o may be n itself.
	ref, inv := refTo(o, typ, forward), refTo(n, typ, !forward)
	n.appendRef(ref)
	// A reference of n to itself has both directions on n.
	o.appendRef(inv)
	return true
}

// refTo returns the ReferenceDescription of a reference of type typ to o.
func refTo(o *Node, typ *ua.NodeID, forward bool) *ua.ReferenceDescription {
	return &ua.ReferenceDescription{
		ReferenceTypeID: typ,
		IsForward:       forward,
		NodeID:          ua.NewExpandedNodeID(o.ID(), "", 0),
		BrowseName:      o.BrowseName(),
		DisplayName:     o.DisplayName(),
		NodeClass:       o.NodeClass(),
		// Browse reports the type definition of the target when it answers
		// (browseTypeDefinition); this one only keeps the field non-nil.
		TypeDefinition: browseTypeDefinition(o),
	}
}

// appendRef appends ref to the references of n.
func (n *Node) appendRef(ref *ua.ReferenceDescription) {
	n.mu.Lock()
	switch {
	case isTypeDefinitionRef(ref):
		n.dropDefaultType()
	case !ref.IsForward && standardID(ref.ReferenceTypeID) == id.HasProperty:
		// "All Properties shall point to the PropertyType" (Part 3 §5.6.3).
		n.setDefaultType(typeDefinitionRef(id.PropertyType, "PropertyType", ua.NodeClassVariableType))
	}
	n.refs = append(n.refs, ref)
	n.noteRefAppended(ref)
	n.mu.Unlock()
}

// holdsRef reports whether the reference n -typ-> o (forward) or o -typ-> n
// (inverse) is recorded already. As AddRef records a reference on both ends,
// it looks on the end with fewer references: a Folder or a type node may hold
// many, its children few.
func (n *Node) holdsRef(o *Node, typ *ua.NodeID, forward bool) bool {
	if o != n && o.refCount() < n.refCount() {
		return o.hasRefTo(n.ID(), typ, !forward)
	}
	return n.hasRefTo(o.ID(), typ, forward)
}

func (n *Node) refCount() int {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return len(n.refs)
}

// hasRefTo reports whether n has a reference of type typ in the given
// direction to target.
func (n *Node) hasRefTo(target, typ *ua.NodeID, forward bool) bool {
	n.mu.RLock()
	defer n.mu.RUnlock()
	for _, r := range n.refs {
		if r == nil || r.IsForward != forward || r.NodeID == nil || r.NodeID.ServerIndex != 0 || !sameNodeID(r.ReferenceTypeID, typ) || !sameNodeID(r.NodeID.NodeID, target) {
			continue
		}
		return true
	}
	return false
}

// standardID returns the identifier of a Node of namespace 0, 0 for others.
func standardID(n *ua.NodeID) uint32 {
	if n == nil || n.Namespace() != 0 {
		return 0
	}
	return n.IntID()
}

// sameNodeID reports whether a and b are the same NodeId (NodeID.Equal,
// which compares without allocating).
func sameNodeID(a, b *ua.NodeID) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equal(b)
}

// refsSnapshot returns a copy of the node's references. The address space
// may be mutated (AddRef/RemoveRef, AddNodes/DeleteNodes) while services
// such as Browse iterate over the references, so readers work on a snapshot.
func (n *Node) refsSnapshot() References {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return slices.Clone(n.refs)
}

// allRefs is refsSnapshot with the References to Nodes of other servers.
func (n *Node) allRefs() References {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return slices.Concat(n.refs, n.remoteRefs)
}

// addRemoteRef adds a Reference of n to a Node of another server, which that
// server alone can give the other end of (Part 4 §5.8.3). It reports whether n
// did not have it.
func (n *Node) addRemoteRef(ref *ua.ReferenceDescription) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.remoteRefIndex(n.remoteRefs, ref.NodeID, ref.ReferenceTypeID, ref.IsForward) >= 0 ||
		n.remoteRefIndex(n.refs, ref.NodeID, ref.ReferenceTypeID, ref.IsForward) >= 0 {
		return false
	}
	n.remoteRefs = append(n.remoteRefs, ref)
	return true
}

// remoteRefIndex returns the index of the Reference to the Node target of
// another server in refs, -1 if there is none. n.mu must be held.
func (n *Node) remoteRefIndex(refs References, target *ua.ExpandedNodeID, typ *ua.NodeID, forward bool) int {
	return slices.IndexFunc(refs, func(r *ua.ReferenceDescription) bool {
		return r != nil && r.IsForward == forward && r.NodeID != nil && r.NodeID.NodeID != nil && r.NodeID.ServerIndex == target.ServerIndex &&
			sameNodeID(r.ReferenceTypeID, typ) && n.sameRemoteNode(r.NodeID, target)
	})
}

// sameRemoteNode reports whether a and b are the same Node of one other server.
func (n *Node) sameRemoteNode(a, b *ua.ExpandedNodeID) bool {
	if s := n.server(); s != nil {
		a, b = s.canonical(a), s.canonical(b)
	}
	return a.NamespaceURI == b.NamespaceURI && sameNodeID(a.NodeID, b.NodeID)
}

// removeRemoteRef removes a Reference of n to a Node of another server.
func (n *Node) removeRemoteRef(target *ua.ExpandedNodeID, typ *ua.NodeID, forward bool) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if i := n.remoteRefIndex(n.remoteRefs, target, typ, forward); i >= 0 {
		n.remoteRefs = slices.Delete(n.remoteRefs, i, i+1)
		return true
	}
	if i := n.remoteRefIndex(n.refs, target, typ, forward); i >= 0 {
		ref := n.refs[i]
		n.refs = slices.Delete(n.refs, i, i+1)
		n.noteSubtypeRef(ref)
		n.invalidateTypeDef()
		return true
	}
	return false
}

// RemoveRef removes the reference of type refTypeID between n and the node
// targetID (n -> target when forward, target -> n otherwise) from both ends,
// as AddRef records it on both. It reports whether either end held it. The
// other end is found through the server of n's namespace; a node that was
// not added to a namespace, or a target on another server, loses this end
// only. An end that has a NodeVersion Property gets a new NodeVersion and a
// GeneralModelChangeEvent reports the change (see [WithModelChangeEvents]).
func (n *Node) RemoveRef(targetID *ua.ExpandedNodeID, refTypeID *ua.NodeID, forward bool) bool {
	mc := n.server().modelChanges()
	removed := n.removeRef(targetID, refTypeID, forward, mc)
	mc.flush()
	return removed
}

// removeRef is RemoveRef; it notes the ends it changes in mc.
func (n *Node) removeRef(targetID *ua.ExpandedNodeID, refTypeID *ua.NodeID, forward bool, mc *modelChanges) bool {
	removed := n.removeRefEnd(targetID, refTypeID, forward)
	if removed {
		mc.note(n, ua.ModelChangeStructureVerbMaskReferenceDeleted)
	}
	if targetID == nil || targetID.NodeID == nil || targetID.ServerIndex != 0 {
		return removed
	}
	t := n
	if !sameNodeID(targetID.NodeID, n.ID()) {
		if t = n.lookup(targetID.NodeID); t == nil {
			return removed
		}
	}
	// A reference of n to itself has both directions on n.
	if t.removeRefEnd(ua.NewExpandedNodeID(n.ID(), "", 0), refTypeID, !forward) {
		removed = true
		mc.note(t, ua.ModelChangeStructureVerbMaskReferenceDeleted)
	}
	return removed
}

// removeRefEnd removes the reference of type refTypeID to targetID in the
// given direction from n only, as the DeleteReferences service does without
// deleteBidirectional (Part 4 §5.8.5). It reports whether n held it.
//
// The references keep their order, which is the order they were added in.
// A node can hold many: a type holds the inverse HasTypeDefinition of each
// of its instances, thousands for BaseDataVariableType once the server
// keeps the diagnostics of many sessions (diagnostics_nodes.go), and every
// node deleted removes one of them. Those of nodes added last or first are
// at the ends, so the search goes from both ends towards the middle: the
// removal of the nodes of the session created last (newSessionWithin
// closes the oldest session that is not activated, often a recent one)
// checks the newest references, that of the oldest session the oldest
// ones, instead of all of them. Before that it looks around the place of the
// removal before: the nodes of one thing (a component of PubSub, a session)
// were added together and go together, so that the next one is often there.
func (n *Node) removeRefEnd(targetID *ua.ExpandedNodeID, refTypeID *ua.NodeID, forward bool) bool {
	if targetID == nil || targetID.NodeID == nil || refTypeID == nil {
		return false
	}
	if targetID.ServerIndex != 0 {
		return n.removeRemoteRef(targetID, refTypeID, forward)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	matches := func(ref *ua.ReferenceDescription) bool {
		// The target tells more references apart than their type.
		return ref != nil && ref.IsForward == forward && ref.NodeID != nil && ref.NodeID.ServerIndex == 0 &&
			sameNodeID(ref.NodeID.NodeID, targetID.NodeID) && sameNodeID(ref.ReferenceTypeID, refTypeID)
	}
	for i := max(0, n.removedAt-nearRemoved); i < min(len(n.refs), n.removedAt+nearRemoved); i++ {
		if matches(n.refs[i]) {
			n.removeRefAt(i)
			return true
		}
	}
	for lo, hi := 0, len(n.refs)-1; lo <= hi; lo, hi = lo+1, hi-1 {
		i := hi
		if matches(n.refs[lo]) {
			i = lo
		} else if !matches(n.refs[hi]) {
			continue
		}
		n.removeRefAt(i)
		return true
	}
	return false
}

// nearRemoved is how many references on each side of the last one removed
// removeRefEnd looks at first.
const nearRemoved = 8

// removeRefAt removes the reference i. The caller holds n.mu.
func (n *Node) removeRefAt(i int) {
	ref := n.refs[i]
	n.refs = slices.Delete(n.refs, i, i+1)
	n.removedAt = i
	n.noteSubtypeRef(ref)
	n.invalidateTypeDef()
	n.nodeVersionKnown = false
}

// removeRefsTo removes the references of n, which has no NodeVersion, to the
// nodes of its server with the NodeIds targets (NodeID.String).
func (n *Node) removeRefsTo(targets map[string]bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.refs = slices.DeleteFunc(n.refs, func(r *ua.ReferenceDescription) bool {
		return r.NodeID.ServerIndex == 0 && targets[r.NodeID.NodeID.String()]
	})
	n.server().noteTypes()
	n.invalidateTypeDef()
}

// lookup returns the node id of the server of n's namespace, nil if n is
// in no namespace of a server or the node does not exist.
func (n *Node) lookup(id *ua.NodeID) *Node {
	ns, ok := n.ns.(*NodeNameSpace)
	if !ok || ns.srv == nil {
		return nil
	}
	return ns.srv.Node(id)
}

// Access returns true if the node has the access level requested.
// It checks both the UserAccessLevel and AccessLevel attributes.
// If neither are present, it assumes global access and returns true.
//
// I'm not sure what the best way to implement "user" specific access levels
// is presently.  Will need functioning user authentication first, and then a way to
// pass it into the nodes user access attribute so it can be checked properly.
func (n *Node) access(flag ua.AccessLevelType) bool {
	return n.grantsLevel(ua.AttributeIDUserAccessLevel, flag) && n.grantsLevel(ua.AttributeIDAccessLevel, flag)
}

// grantsLevel reports whether the attribute attr of n, its AccessLevel or
// UserAccessLevel, has the bits flag. One that n does not have grants all, one
// that is no Byte nothing.
func (n *Node) grantsLevel(attr ua.AttributeID, flag ua.AccessLevelType) bool {
	dv := n.getAttr(attr)
	if dv == nil {
		return true
	}
	level, ok := dv.Value.Value().(uint8)
	return ok && level&uint8(flag) != 0
}

// Access returns true if the node has the access level requested.
func (n *Node) Access(flag ua.AccessLevelType) bool {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.access(flag)
}

// accessStatus is the status of a read or write that needs flag (Part 4 §5.11):
// BadNotReadable or BadNotWritable when AccessLevel rules it out for everyone,
// BadUserAccessDenied when only UserAccessLevel does.
func (n *Node) accessStatus(flag ua.AccessLevelType) ua.StatusCode {
	if dv := n.getAttr(ua.AttributeIDAccessLevel); dv != nil {
		if val, ok := dv.Value.Value().(uint8); ok && val&uint8(flag) == 0 {
			if flag&ua.AccessLevelTypeCurrentRead != 0 {
				return ua.StatusBadNotReadable
			}
			return ua.StatusBadNotWritable
		}
	}
	if !n.access(flag) {
		return ua.StatusBadUserAccessDenied
	}
	return ua.StatusOK
}

// AccessStatus returns the status of a read or write of the node that needs
// flag, StatusOK if it is allowed.
func (n *Node) AccessStatus(flag ua.AccessLevelType) ua.StatusCode {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.accessStatus(flag)
}

// permissionsChanged starts a new generation of the access attributes of n
// (permGen).
func (n *Node) permissionsChanged() {
	if n != nil {
		n.permGen.Add(1)
	}
}
