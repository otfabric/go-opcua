// SPDX-License-Identifier: MIT

package ua

import (
	"reflect"
	"strconv"
)

// Fields that take a subtype of their DataType in the JSON and XML encodings:
// a field whose DataType is an abstract Structure, or that allows subtypes, is
// an ExtensionObject (OPC 10000-6 §5.1.7, §5.1.8). They are marked with the
// option "subtypes" of the struct tag. A Go field of such a DataType holds the
// structure itself, as an interface or a pointer.

const subtypesTag = ",subtypes"

// holdsSubtypes reports whether a field of type t can be marked with the option
// "subtypes": an interface, a pointer to a structure, or a slice of those.
func holdsSubtypes(t reflect.Type) bool {
	if t.Kind() == reflect.Slice {
		t = t.Elem()
	}
	return t.Kind() == reflect.Interface || kindOf(t) == kindStructPtr
}

// typeURI is the key of a NodeId in the namespace uri, whatever its
// NamespaceIndex is.
func typeURI(uri string, id *NodeID) string {
	return strconv.Itoa(len(uri)) + ":" + uri + nodeIDIdentifier(id)
}

// expandedTypeID returns id, a NodeId of the type, as the encodings write it: in
// the namespace of the type if it has one.
func (si *structInfo) expandedTypeID(id *NodeID) *ExpandedNodeID {
	return &ExpandedNodeID{NodeID: id, NamespaceURI: si.namespaceURI}
}

// newByExpandedID returns a new value of the type the NodeId of a DataType or of an
// encoding identifies, by its NamespaceURI or its NamespaceIndex, nil if it is
// unknown.
func (o *codecOptions) newByExpandedID(x *ExpandedNodeID) interface{} {
	if x.ServerIndex != 0 {
		return nil
	}
	uri := x.NamespaceURI
	if uri == "" {
		uri, _ = o.namespaceURI(x.NodeID.ns)
	}
	if uri != "" {
		codecTypes.mu.RLock()
		si := codecTypes.byURI[typeURI(uri, x.NodeID)]
		codecTypes.mu.RUnlock()
		if si != nil {
			return reflect.New(si.typ).Interface()
		}
	}
	if x.NamespaceURI != "" {
		return nil
	}
	return codecTypes.newByTypeID(x.NodeID)
}

// subtypedValue returns the ExtensionObject of v, a value of a field that takes
// subtypes, nil for NULL.
func subtypedValue(format string, v reflect.Value) (*ExtensionObject, error) {
	if v.IsNil() {
		return nil, nil
	}
	x := NewExtensionObject(v.Interface())
	if isNullExtensionObject(x) {
		return nil, nil // an interface that holds a nil pointer
	}
	t := reflect.TypeOf(x.Value)
	if kindOf(t) != kindStructPtr {
		return nil, codecError(StatusBadEncodingError, format, "", "%s is not a structure", t)
	}
	if isNullExpandedNodeID(x.TypeID) && codecTypes.structInfo(t.Elem()).dataTypeID == nil {
		return nil, codecError(StatusBadEncodingError, format, "", "%s has no NodeId to be the TypeId of an ExtensionObject", t)
	}
	return x, nil
}

func (e *jsonEncoder) subtyped(v reflect.Value) error {
	if v.Kind() != reflect.Slice {
		x, err := subtypedValue("json", v)
		if err != nil {
			return err
		}
		return e.extensionObject(x)
	}
	if v.IsNil() {
		e.null()
		return nil
	}
	e.raw("[")
	for i := range v.Len() {
		if i > 0 {
			e.raw(",")
		}
		if err := e.subtyped(v.Index(i)); err != nil {
			return err
		}
	}
	e.raw("]")
	return nil
}

func (e *xmlEncoder) subtyped(x *xmlElem, v reflect.Value) error {
	if err := e.enter(); err != nil {
		return err
	}
	defer func() { e.depth-- }()
	if v.Kind() != reflect.Slice {
		p, err := subtypedValue("xml", v)
		if err != nil || p == nil {
			return err
		}
		return e.extensionObject(x, p)
	}
	for i := range v.Len() { // not nil: left out of the structure
		el := x.add(builtinTypeNames[TypeIDExtensionObject])
		if isNullValue(v.Index(i)) {
			e.setNil(el)
			continue
		}
		if err := e.subtyped(el, v.Index(i)); err != nil {
			return err
		}
	}
	return nil
}

// field writes the field i of a structure.
func (e *jsonEncoder) field(info *structInfo, i int, f reflect.Value) error {
	if info.subtypes[i] {
		return e.subtyped(f)
	}
	return e.value(f)
}

func (e *xmlEncoder) field(x *xmlElem, info *structInfo, i int, f reflect.Value) error {
	if info.subtypes[i] {
		return e.subtyped(x, f)
	}
	return e.content(x, f)
}

// isDefaultField reports whether the field i of a structure has the default value
// of its DataType, for an ExtensionObject NULL.
func (si *structInfo) isDefaultField(i int, f reflect.Value) bool {
	if si.subtypes[i] {
		return f.IsNil()
	}
	return isDefaultValue(f)
}

// ensurePresentField is [ensurePresent] for the field i of a structure. A present
// NULL ExtensionObject has no Go value that is not absent.
func (si *structInfo) ensurePresentField(i int, f reflect.Value) bool {
	if si.subtypes[i] && !isPresent(f) {
		if f.Kind() != reflect.Slice {
			return false
		}
		f.Set(reflect.MakeSlice(f.Type(), 0, 0))
	}
	return ensurePresent(f)
}

// assignSubtype sets dst to v if its type is one of the field.
func assignSubtype(dst reflect.Value, v interface{}) bool {
	rv := reflect.ValueOf(v)
	if !rv.IsValid() || kindOf(rv.Type()) != kindStructPtr || !rv.Type().AssignableTo(dst.Type()) {
		return false
	}
	dst.Set(rv)
	return true
}

// field decodes the field i of a structure.
func (d *jsonDecoder) field(info *structInfo, i int, n *jsonNode, dst reflect.Value) error {
	if info.subtypes[i] {
		return d.subtyped(n, dst)
	}
	return d.value(n, dst)
}

func (d *jsonDecoder) subtyped(n *jsonNode, dst reflect.Value) error {
	if n.isNull() {
		dst.SetZero()
		return nil
	}
	if dst.Kind() == reflect.Slice {
		if n.kind != jsonArray {
			return d.mismatch(n, dst.Type().String())
		}
		s := reflect.MakeSlice(dst.Type(), len(n.arr), len(n.arr))
		for i := range n.arr {
			if err := d.subtyped(&n.arr[i], s.Index(i)); err != nil {
				return err
			}
		}
		dst.Set(s)
		return nil
	}
	if n.kind != jsonObject {
		return d.mismatch(n, "ExtensionObject")
	}
	if len(n.keys) == 0 {
		dst.SetZero()
		return nil
	}
	typeNode, encNode, body := n.get("UaTypeId"), n.get("UaEncoding"), n.get("UaBody")
	if typeNode == nil && n.get("TypeId") != nil {
		typeNode, encNode, body = n.get("TypeId"), n.get("Encoding"), n.get("Body")
	}
	if typeNode.isNull() {
		if dst.Kind() == reflect.Interface {
			return d.errorf("%s without UaTypeId", dst.Type())
		}
		return d.value(n, dst) // the structure itself, as before v1.43.0
	}
	if !encNode.isNull() && encNode.s != "0" {
		x, err := d.extensionObject(n)
		if err != nil {
			return err
		}
		if !assignSubtype(dst, x.Value) {
			return d.errorf("the body of the ExtensionObject %s is not a decoded %s", x.TypeID, dst.Type())
		}
		return nil
	}
	id, err := d.expandedNodeID(typeNode, true)
	if err != nil {
		return err
	}
	v := d.o.newByExpandedID(id)
	if n := id.localID(); v == nil && n != nil {
		v = d.newByUaTypeID(n)
	}
	if !assignSubtype(dst, v) {
		return d.errorf("%s is not a subtype of %s", d.o.formatExpandedNodeID(id), dst.Type())
	}
	if body == nil {
		body = n // in place, next to the UaTypeId (OPC 10000-6 §5.4.2.16)
	}
	return d.structure(body, subtypedStruct(dst))
}

// subtypedStruct returns the structure dst, an interface or a pointer, has.
func subtypedStruct(dst reflect.Value) reflect.Value {
	if dst.Kind() == reflect.Interface {
		dst = dst.Elem()
	}
	return dst.Elem()
}

// field decodes the field i of a structure.
func (d *xmlDecoder) field(info *structInfo, i int, n *xmlNode, dst reflect.Value) error {
	if info.subtypes[i] {
		return d.subtyped(n, dst)
	}
	return d.value(n, dst)
}

func (d *xmlDecoder) subtyped(n *xmlNode, dst reflect.Value) error {
	if n.null {
		dst.SetZero()
		return nil
	}
	if dst.Kind() == reflect.Slice {
		s := reflect.MakeSlice(dst.Type(), len(n.kids), len(n.kids))
		for i, kid := range n.kids {
			if err := d.subtyped(kid, s.Index(i)); err != nil {
				return err
			}
		}
		dst.Set(s)
		return nil
	}
	if len(n.kids) == 0 {
		dst.SetZero()
		return nil
	}
	var id *xmlNode
	if t := n.child("TypeId"); t != nil {
		id = t.child("Identifier")
	}
	if id == nil {
		if dst.Kind() == reflect.Interface {
			return d.errorf(n, "%s without TypeId", dst.Type())
		}
		return d.value(n, dst) // the structure itself, as before v1.43.0
	}
	body := n.child("Body")
	if body != nil && len(body.kids) == 1 && body.kids[0].name != "ByteString" {
		x := d.identifier(id.text)
		if !assignSubtype(dst, d.o.newByExpandedID(x)) {
			return d.errorf(n, "%s is not a subtype of %s", d.o.formatExpandedNodeID(x), dst.Type())
		}
		return d.structure(body.kids[0], subtypedStruct(dst))
	}
	x, err := d.extensionObject(n)
	if err != nil {
		return err
	}
	if x.Value == nil && isNullNodeID(x.TypeID.NodeID) {
		dst.SetZero()
		return nil
	}
	if !assignSubtype(dst, x.Value) {
		return d.errorf(n, "the body of the ExtensionObject %s is not a decoded %s", x.TypeID, dst.Type())
	}
	return nil
}
