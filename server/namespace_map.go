// SPDX-License-Identifier: MIT

package server

import (
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/server/attrs"
	"github.com/otfabric/go-opcua/ua"
)

// MapNamespace provides a convenient way to have data mapped to the OPC server
// without having to map your application data to the OPC-UA data abstraction.
//
// It (currently) supports ints, floats, strings, and timestamps. No maps inside of maps.
//
// The DataType and the ValueRank of a key are those of its value. A client
// writes values of that type and rank (Part 4 §5.11.4.2).
//
// To notify subscribers of changes, be sure to call ChangeNotification(key) after changing the value.
// To be notified of changes from the opc-ua server to the map, receive on ExternalNotification channel.
type MapNamespace struct {
	srv  *Server
	name string
	Mu   sync.RWMutex
	Data map[string]any

	// This can be used to be alerted when a value is changed from the opc server
	ExternalNotification chan string

	id uint16

	// nullTypes are the types of the keys a client wrote a null value to,
	// which has none. Guarded by Mu.
	nullTypes map[string]mapType

	// later are the Nodes whose change is announced once Mu is free, by
	// the one goroutine that announces says is running. Guarded by laterMu.
	laterMu   sync.Mutex
	later     []*ua.NodeID
	announces bool
}

// GetValue returns the value associated with key from the MapNamespace.
// This function handles locking and getting the value.
//
// Returns nil if the value doesn't exist.
func (ns *MapNamespace) GetValue(key string) any {
	ns.Mu.RLock()
	defer ns.Mu.RUnlock()
	return ns.Data[key]
}

// SetValue updates the value associated with a key and triggers the change notification
// to the OPC server.
func (ns *MapNamespace) SetValue(key string, value any) {
	ns.Mu.Lock()
	ns.Data[key] = value
	delete(ns.nullTypes, key)
	ns.Mu.Unlock()
	// Without Mu, which the sample of a monitored item takes.
	ns.ChangeNotification(key)
}

// ChangeNotification notifies OPC UA subscribers if a key was changed without using the
// SetValue function. It may be called with Mu locked (not with Mu read-locked): the
// subscribers then get the value that the key has when Mu is unlocked.
func (ns *MapNamespace) ChangeNotification(key string) {
	ns.srv.ChangeNotification(ua.NewStringNodeID(ns.id, key))
}

// announceLater reports whether Mu is locked, perhaps by the caller, and the
// change of n is announced once it is not.
func (ns *MapNamespace) announceLater(n *ua.NodeID) bool {
	if ns.Mu.TryRLock() {
		ns.Mu.RUnlock()
		return false
	}
	ns.laterMu.Lock()
	defer ns.laterMu.Unlock()
	if !slices.ContainsFunc(ns.later, n.Equal) {
		ns.later = append(ns.later, n)
	}
	if !ns.announces {
		ns.announces = true
		go ns.announce()
	}
	return true
}

// announce announces the changes of later. Reading a value waits for Mu.
func (ns *MapNamespace) announce() {
	for {
		ns.laterMu.Lock()
		nodes := ns.later
		ns.later = nil
		ns.announces = len(nodes) > 0
		ns.laterMu.Unlock()
		if len(nodes) == 0 {
			return
		}
		for _, n := range nodes {
			ns.announceNode(n)
		}
	}
}

// announceNode announces the change of n. An AccessController that panics must
// not end the process.
func (ns *MapNamespace) announceNode(n *ua.NodeID) {
	defer func() {
		if r := recover(); r != nil {
			logPanic(ns.srv.cfg.logger, "announcing a change of a MapNamespace", r)
		}
	}()
	ns.srv.changeNotification(n)
}

func NewMapNamespace(srv *Server, name string) *MapNamespace {
	mrw := MapNamespace{
		srv:                  srv,
		name:                 name,
		Data:                 make(map[string]any),
		nullTypes:            make(map[string]mapType),
		ExternalNotification: make(chan string),
	}
	srv.AddNamespace(&mrw)
	return &mrw
}

func (ns *MapNamespace) ID() uint16 {
	return ns.id
}
func (ns *MapNamespace) SetID(id uint16) {
	ns.id = id
}

func (ns *MapNamespace) Browse(bd *ua.BrowseDescription) *ua.BrowseResult {
	ns.srv.cfg.logger.Debug("browse request", "node_id", bd.NodeID, "result_mask", bd.ResultMask)
	if stop := ns.srv.cfg.testStop; stop != nil {
		stop("browse request", bd.NodeID)
	}
	ns.Mu.RLock()
	_, ok := ns.Data[bd.NodeID.StringID()]
	keys := slices.Collect(maps.Keys(ns.Data))
	ns.Mu.RUnlock()

	var all References
	switch {
	case bd.NodeID.IntID() == id.RootFolder:
		all = References{ns.typeRef(id.FolderType, "FolderType", ua.NodeClassObjectType), {
			ReferenceTypeID: ua.NewNumericNodeID(0, id.Organizes),
			IsForward:       true,
			NodeID:          ua.NewNumericExpandedNodeID(ns.id, id.ObjectsFolder),
			BrowseName:      ns.objectsName(),
			DisplayName:     &ua.LocalizedText{EncodingMask: ua.LocalizedTextText, Text: ns.name},
			NodeClass:       ua.NodeClassObject,
			TypeDefinition:  ua.NewNumericExpandedNodeID(0, id.FolderType),
		}}
	case bd.NodeID.IntID() == id.ObjectsFolder:
		all = References{ns.typeRef(id.FolderType, "FolderType", ua.NodeClassObjectType)}
		for _, key := range keys {
			all = append(all, &ua.ReferenceDescription{
				ReferenceTypeID: ua.NewNumericNodeID(0, id.HasComponent),
				IsForward:       true,
				NodeID:          ua.NewStringExpandedNodeID(ns.id, key),
				BrowseName:      &ua.QualifiedName{NamespaceIndex: ns.id, Name: key},
				DisplayName:     &ua.LocalizedText{EncodingMask: ua.LocalizedTextText, Text: key},
				NodeClass:       ua.NodeClassVariable, // when support is added for nested maps, this will be NodeClassObject
				TypeDefinition:  ua.NewNumericExpandedNodeID(0, id.BaseDataVariableType),
			})
		}
	case ok && bd.NodeID.IntID() == 0:
		all = References{ns.typeRef(id.BaseDataVariableType, "BaseDataVariableType", ua.NodeClassVariableType)}
	default:
		return &ua.BrowseResult{StatusCode: ua.StatusBadNodeIDUnknown}
	}
	refs := make([]*ua.ReferenceDescription, 0, len(all))
	filter := refFilter{srv: ns.srv, desc: bd}
	for _, r := range all {
		if filter.suitable(r) {
			refs = append(refs, applyBrowseResultMask(r, bd.ResultMask))
		}
	}
	return &ua.BrowseResult{
		StatusCode: ua.StatusGood,
		References: refs,
	}
}

// typeRef is the HasTypeDefinition Reference to a type of namespace 0: each
// Object and each Variable "shall have exactly one type definition" (Part 3
// §5.5.1, §5.6.2).
func (ns *MapNamespace) typeRef(typ uint32, name string, class ua.NodeClass) *ua.ReferenceDescription {
	return &ua.ReferenceDescription{
		ReferenceTypeID: ua.NewNumericNodeID(0, id.HasTypeDefinition),
		IsForward:       true,
		NodeID:          ua.NewNumericExpandedNodeID(0, typ),
		BrowseName:      &ua.QualifiedName{Name: name},
		DisplayName:     &ua.LocalizedText{EncodingMask: ua.LocalizedTextText, Text: name},
		NodeClass:       class,
		TypeDefinition:  ua.NewTwoByteExpandedNodeID(0),
	}
}

// objectsName is the BrowseName of the Objects node, which is a Node of this
// namespace.
func (ns *MapNamespace) objectsName() *ua.QualifiedName {
	return &ua.QualifiedName{NamespaceIndex: ns.id, Name: ns.name}
}

func (ns *MapNamespace) Attribute(n *ua.NodeID, a ua.AttributeID) *ua.DataValue {
	ns.srv.cfg.logger.Debug("read", "node_id", n, "attribute", a)

	if n.IntID() != 0 {
		// this is not one of our normal tags.
		var object *Node
		switch n.IntID() {
		case id.RootFolder:
			object = ns.Root()
		case id.ObjectsFolder:
			object = ns.Objects()
		default:
			// A NodeId that is valid and not in the AddressSpace (Part 4
			// Table 179).
			return &ua.DataValue{
				EncodingMask:    ua.DataValueServerTimestamp | ua.DataValueStatusCode,
				ServerTimestamp: time.Now(),
				Status:          ua.StatusBadNodeIDUnknown,
			}
		}

		if a == ua.AttributeIDNodeID {
			return DataValueFromValue(n)
		}
		attrval, err := object.Attribute(a)
		if err != nil {
			return &ua.DataValue{
				EncodingMask:    ua.DataValueServerTimestamp | ua.DataValueStatusCode,
				ServerTimestamp: time.Now(),
				Status:          ua.StatusBadAttributeIDInvalid,
			}
		}

		return attrval.Value

	}

	dv := &ua.DataValue{
		EncodingMask:    ua.DataValueServerTimestamp | ua.DataValueStatusCode,
		ServerTimestamp: time.Now(),
		Status:          ua.StatusBad,
	}

	key := n.StringID()
	ns.Mu.RLock()
	data, ok := ns.Data[key]
	typ := ns.typeOf(key)
	ns.Mu.RUnlock()
	if !ok {
		dv.Status = ua.StatusBadNodeIDUnknown
		return dv
	}

	ns.srv.cfg.logger.Debug("read request", "key", key, "namespace", ns.name)

	// because our data is native go types we don't have any of the ua "attributes" attached to it.
	// so depending on what attribute the client wants, we'll inspect the data and return the appropriate
	// thing
	switch a {

	case ua.AttributeIDNodeID:
		dv.Status = ua.StatusOK
		dv.EncodingMask |= ua.DataValueValue
		dv.Value = ua.MustVariant(n)

		// we are going to use the node id directly to look it up from our data map.
	case ua.AttributeIDValue:
		if i, ok := data.(int); ok {
			// we can't use an int because it is of unspecified length.  I'm going to use int64 so that we don't
			// have to worry about cutting data off. probably.
			data = int64(i)
		}
		v, err := ua.NewVariant(data)
		if err != nil {
			// A value no Variant holds is "a programming or configuration
			// error" of the application (Bad_InternalError, Part 4 Table 179).
			ns.srv.cfg.logger.Error("value of a MapNamespace has no OPC UA type", "key", key, "error", err)
			dv.Status = ua.StatusBadInternalError
			return dv
		}
		dv.Status = ua.StatusOK
		dv.EncodingMask |= ua.DataValueValue
		dv.Value = v
		// nothing in this namespace has an ID Description
	case ua.AttributeIDDescription:
		dv.Status = ua.StatusOK
		dv.EncodingMask |= ua.DataValueValue
		dv.Value = ua.MustVariant(&ua.LocalizedText{EncodingMask: ua.LocalizedTextText, Text: ""})

	case ua.AttributeIDBrowseName:
		dv.Status = ua.StatusOK
		dv.EncodingMask |= ua.DataValueValue
		dv.Value = ua.MustVariant(&ua.QualifiedName{NamespaceIndex: ns.id, Name: key})
	case ua.AttributeIDDisplayName:
		dv.Status = ua.StatusOK
		dv.EncodingMask |= ua.DataValueValue
		dv.Value = ua.MustVariant(attrs.DisplayName(key, key))
	case ua.AttributeIDAccessLevel, ua.AttributeIDUserAccessLevel:
		// Every value of the map is read and written by every session.
		dv.Status = ua.StatusOK
		dv.EncodingMask |= ua.DataValueValue
		dv.Value = ua.MustVariant(defaultVariableAccessLevel)
	case ua.AttributeIDAccessLevelEx:
		// The AccessLevel as the first 8 bits, and nothing above them
		// (Part 3 §8.58): a Write replaces a value of the map whole, also
		// one of an IndexRange, which is merged into a copy.
		dv.Status = ua.StatusOK
		dv.EncodingMask |= ua.DataValueValue
		dv.Value = ua.MustVariant(uint32(defaultVariableAccessLevel))
	case ua.AttributeIDHistorizing:
		// The Mandatory Historizing of a Variable (Part 3 §5.6.2): the
		// server keeps no history of the map.
		dv.Status = ua.StatusOK
		dv.EncodingMask |= ua.DataValueValue
		dv.Value = ua.MustVariant(false)

	case ua.AttributeIDNodeClass:
		dv.Status = ua.StatusOK
		dv.EncodingMask |= ua.DataValueValue
		dv.Value = ua.MustVariant(int32(ua.NodeClassVariable))
	case ua.AttributeIDEventNotifier:
		// Objects and Views have it (Part 3 §5.4, §5.5.1); the keys of the
		// map are Variables.
		dv.Status = ua.StatusBadAttributeIDInvalid

	// values are in section 5.1.2 of the standard.
	// https://reference.opcfoundation.org/Core/Part6/v104/docs/5.1.2
	case ua.AttributeIDDataType:
		dv.Status = ua.StatusOK
		dv.EncodingMask |= ua.DataValueValue
		dv.Value = ua.MustVariant(typ.dataType)

	case ua.AttributeIDValueRank:
		dv.Status = ua.StatusOK
		dv.EncodingMask |= ua.DataValueValue
		dv.Value = ua.MustVariant(typ.rank)

	case ua.AttributeIDArrayDimensions:
		// "If the maximum is unknown the value shall be 0" (Part 3 §5.6.2).
		dv.Status = ua.StatusOK
		dv.EncodingMask |= ua.DataValueValue
		dv.Value = ua.MustVariant(make([]uint32, max(0, typ.rank)))
	default:
		return dv
	}

	if dv.Value == nil {
		ns.srv.cfg.logger.Warn("bad dv value")
	} else {
		ns.srv.cfg.logger.Debug("read complete", "key", key, "value", dv.Value)
	}

	return dv
}

func (ns *MapNamespace) SetAttribute(node *ua.NodeID, attr ua.AttributeID, val *ua.DataValue) ua.StatusCode {

	ns.srv.cfg.logger.Debug("pre-write", "namespace", ns.name)

	key := node.StringID()

	// we would normally look up the node in our actual address space, but since that's dumb, we're just
	// going to use the node id directly to look it up from our data map.
	//
	// Only the Value is stored. Other Attributes are synthesised by
	// Attribute and a write of one is dropped here; the Write service
	// refuses it before (checkAttributeWrite: the map exposes no WriteMask,
	// so nothing but the Value is writable, Part 3 §5.2.7).
	if attr == ua.AttributeIDValue {
		// A Value write without a value has nothing to store (Part 4
		// §5.11.4); without this guard it dereferences a nil Variant.
		if val == nil || val.Value == nil {
			return ua.StatusBadTypeMismatch
		}
		if st := ns.write(node, val.Value); st != ua.StatusOK {
			return st
		}
	}

	// notify the opc ua server the value has changed.
	ns.srv.ChangeNotification(node)
	// notify the non-opc application the value has changed.
	select {
	case ns.ExternalNotification <- key:
	default:
	}

	return ua.StatusOK
}

// write stores the value v a client writes to node: a value of another type
// than that of the key is Bad_TypeMismatch (Part 4 §5.11.4.2), a node that is
// no key has no value to write.
func (ns *MapNamespace) write(node *ua.NodeID, v *ua.Variant) ua.StatusCode {
	if node.IntID() == id.ObjectsFolder {
		return ua.StatusBadAttributeIDInvalid
	}
	key := node.StringID()
	ns.Mu.Lock()
	defer ns.Mu.Unlock()
	if _, ok := ns.Data[key]; !ok || node.IntID() != 0 {
		return ua.StatusBadNodeIDUnknown
	}
	typ := ns.typeOf(key)
	if b, ok := v.Value().([]byte); ok && standardID(typ.dataType) == id.Byte && rankTakes(typ.rank, 1) {
		v = ua.MustVariant(ua.ByteArray(b)) // as byteArrayOf
	}
	if v.Value() == nil {
		ns.Data[key], ns.nullTypes[key] = nil, typ
		return ua.StatusOK
	}
	if takes, _ := ns.srv.takesType(typ.dataType, v); !takes || !rankTakes(typ.rank, dimensionsOf(v)) {
		return ua.StatusBadTypeMismatch
	}
	ns.Data[key] = v.Value()
	delete(ns.nullTypes, key)
	return ua.StatusOK
}

// mapType is the DataType and the ValueRank of a key.
type mapType struct {
	dataType *ua.NodeID
	rank     int32
}

// typeOf returns the type of key: that of its value, the built-in type it has
// in a Variant, and any for one that has none. Mu is locked.
func (ns *MapNamespace) typeOf(key string) mapType {
	data := ns.Data[key]
	if t, ok := ns.nullTypes[key]; ok && data == nil {
		return t
	}
	if i, ok := data.(int); ok {
		data = int64(i) // as Attribute returns it
	}
	v, err := ua.NewVariant(data)
	if err != nil || v.Value() == nil || v.Type() == ua.TypeIDVariant {
		t := mapType{dataType: ua.NewNumericNodeID(0, id.BaseDataType), rank: valueRankAny}
		if err == nil && v.IsArray() {
			t.rank = int32(dimensionsOf(v))
		}
		return t
	}
	t := mapType{dataType: ua.NewNumericNodeID(0, uint32(v.Type())), rank: valueRankScalar}
	if n := dimensionsOf(v); n > 0 {
		t.rank = int32(n)
	}
	return t
}

func (ns *MapNamespace) Name() string {
	return ns.name
}
func (ns *MapNamespace) AddNode(n *Node) *Node {
	return n
}
func (ns *MapNamespace) DeleteNode(id *ua.NodeID) ua.StatusCode {
	return ua.StatusBadNodeIDUnknown
}
func (ns *MapNamespace) Node(id *ua.NodeID) *Node {
	return nil

}
func (ns *MapNamespace) Objects() *Node {
	oid := ua.NewNumericNodeID(ns.ID(), id.ObjectsFolder)
	//eoid := ua.NewNumericExpandedNodeID(ns.ID(), id.ObjectsFolder)
	//reftype := ua.NewTwoByteNodeID(uint8(id.HasComponent)) // folder
	n := NewNode(
		oid,
		map[ua.AttributeID]*ua.DataValue{
			ua.AttributeIDNodeClass:     DataValueFromValue(int32(ua.NodeClassObject)),
			ua.AttributeIDBrowseName:    DataValueFromValue(ns.objectsName()),
			ua.AttributeIDDisplayName:   DataValueFromValue(attrs.DisplayName(ns.name, ns.name)),
			ua.AttributeIDDescription:   DataValueFromValue(&ua.LocalizedText{}),
			ua.AttributeIDEventNotifier: DataValueFromValue(byte(0)),
		},
		[]*ua.ReferenceDescription{},
		nil,
	)
	return n

}
func (ns *MapNamespace) Root() *Node {
	n := NewNode(
		ua.NewNumericNodeID(ns.ID(), id.RootFolder),
		map[ua.AttributeID]*ua.DataValue{
			ua.AttributeIDNodeClass:     DataValueFromValue(int32(ua.NodeClassObject)),
			ua.AttributeIDBrowseName:    DataValueFromValue(&ua.QualifiedName{NamespaceIndex: ns.id, Name: "Root"}),
			ua.AttributeIDDisplayName:   DataValueFromValue(attrs.DisplayName("Root", "")),
			ua.AttributeIDDescription:   DataValueFromValue(&ua.LocalizedText{}),
			ua.AttributeIDEventNotifier: DataValueFromValue(byte(0)),
		},
		[]*ua.ReferenceDescription{},
		nil,
	)
	return n

}
