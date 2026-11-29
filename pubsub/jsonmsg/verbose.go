// SPDX-License-Identifier: MIT

package jsonmsg

import (
	"bytes"
	"encoding/json"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/otfabric/go-opcua/ua"
)

// opcuaNamespace is namespace 0, which a DataTypeSchemaHeader leaves out.
const opcuaNamespace = "http://opcfoundation.org/UA/"

// metaDataOf returns the metadata of a field of md, nil if there is none.
func metaDataOf(md *ua.DataSetMetaDataType, index uint16) *ua.FieldMetaData {
	if md == nil || int(index) >= len(md.Fields) {
		return nil
	}
	return md.Fields[index]
}

// verboseField writes x, a Variant or DataValue with the value v, as a DataSet
// field with the metadata f in md: the UaType and UaTypeId of a concrete
// DataType are omitted and a Variant is collapsed to its Value (Part 14
// §7.2.5.4.2). "If RawData =FALSE, then the Publisher always includes the full
// Variant with the UaType or ExtensionObject with UaTypeId" for the fields the
// DataSetMetaData does not type (§7.2.5.4.3); if it is TRUE, they have no UaType
// and UaTypeId (Table 186).
func (e *encoder) verboseField(x any, v *ua.Variant, md *ua.DataSetMetaDataType, f *ua.FieldMetaData, raw, dataValue bool, co []ua.CodecOption) error {
	b, err := ua.EncodeJSON(x, co...)
	if err != nil {
		return err
	}
	if kind(b) != '{' {
		e.buf.Write(b) // a Variant without value
		return nil
	}
	ms, _ := objectMembers(b, math.MaxInt32) // the object just written
	concrete := byte(ua.TypeIDNull)
	if v != nil {
		concrete = byte(v.Type())
	}
	// A value of another type (a bad status in place of the value, Table 35)
	// is not the one the metadata describes.
	typed := concrete == f.BuiltInType
	// "BaseDataType" and the ValueRanks Any (-2) and OneOrMoreDimensions (0).
	abstract := f.BuiltInType == byte(ua.TypeIDVariant) || f.ValueRank == -2 || f.ValueRank == 0
	_, matrix := lookup(ms, "Dimensions")
	if raw && !typed && concrete == byte(ua.TypeIDStatusCode) {
		abstract = false // in place of the value too
	}

	var out []member
	value := json.RawMessage("null")
	for _, m := range ms {
		switch m.key {
		case "UaType":
			if raw || (typed && !abstract) {
				continue
			}
		case "Value":
			m.val = e.verboseMember(m.val, md, f, raw, typed, abstract, co)
			value = m.val
		}
		out = append(out, m)
	}
	if !dataValue && !matrix && (raw || typed) && !abstract {
		e.buf.Write(value)
		return nil
	}
	o := e.object()
	for _, m := range out {
		o.key(m.key)
		e.buf.Write(m.val)
	}
	o.end()
	return nil
}

// verboseMember writes the Value of a field.
func (e *encoder) verboseMember(val json.RawMessage, md *ua.DataSetMetaDataType, f *ua.FieldMetaData, raw, typed, abstract bool, co []ua.CodecOption) json.RawMessage {
	if raw {
		val = withoutTypes(val)
	}
	if !typed {
		return val
	}
	if f.BuiltInType == byte(ua.TypeIDExtensionObject) {
		// "Structure using subtype of the DataType in the FieldMetaData" has
		// its UaTypeId (Table 186).
		ids := typeIDs(md, f, e.opts.NamespaceArray, co)
		return each(val, func(x json.RawMessage) json.RawMessage { return withoutTypeID(x, ids) })
	}
	if f.BuiltInType == byte(ua.TypeIDInt32) {
		// "When an Enumeration is encoded in a Variant [...] the value is
		// encoded as a JSON number" (OPC 10000-6 §5.4.4.2).
		if def := enumOf(md, f); def != nil && !abstract {
			return each(val, func(x json.RawMessage) json.RawMessage { return verboseEnum(x, def) })
		}
	}
	return val
}

// each applies f to a value or to every element of an array.
func each(val json.RawMessage, f func(json.RawMessage) json.RawMessage) json.RawMessage {
	if kind(val) != '[' {
		return f(val)
	}
	var els []json.RawMessage
	_ = json.Unmarshal(val, &els) // the array just written
	var b bytes.Buffer
	b.WriteByte('[')
	for i, x := range els {
		if i > 0 {
			b.WriteByte(',')
		}
		b.Write(f(x))
	}
	b.WriteByte(']')
	return b.Bytes()
}

// typeIDs returns the UaTypeIds of the Structure DataType of a field: its NodeId,
// and the one of its encoding in the StructureDescription of md, which names the
// body of a Go type without [ua.RegisterDataTypeInfo]. The NamespaceIndexes of md
// are those of its own namespaces, "The first entry in this array maps to
// NamespaceIndex 1" (OPC 10000-5 §12.31, Part 14 §6.2.3.2.2), if it has any, and
// become URIs with the array namespaces of the values.
func typeIDs(md *ua.DataSetMetaDataType, f *ua.FieldMetaData, namespaces []string, co []ua.CodecOption) [][]byte {
	if f.DataType == nil {
		return nil
	}
	if len(md.Namespaces) > 0 && namespaces != nil {
		co = append(slices.Clone(co), ua.WithNamespaceArray(append([]string{opcuaNamespace}, md.Namespaces...)))
	}
	ids := make([][]byte, 0, 2)
	add := func(n *ua.NodeID) {
		if id, err := ua.EncodeJSON(n, co...); err == nil {
			ids = append(ids, id)
		}
	}
	add(f.DataType)
	for _, d := range md.StructureDataTypes {
		if d == nil || !f.DataType.Equal(d.DataTypeID) || d.StructureDefinition == nil {
			continue
		}
		if enc := d.StructureDefinition.DefaultEncodingID; enc != nil && !enc.Equal(ua.NewTwoByteNodeID(0)) {
			add(enc)
		}
	}
	return ids
}

// withoutTypeID is a structure without its UaTypeId if that is one of ids. The
// fields of a body in another encoding stay (OPC 10000-6 §5.4.2.16 Table 40).
func withoutTypeID(x json.RawMessage, ids [][]byte) json.RawMessage {
	if kind(x) != '{' {
		return x
	}
	ms, _ := objectMembers(x, math.MaxInt32)
	t, ok := lookup(ms, "UaTypeId")
	if !ok || !slices.ContainsFunc(ids, func(id []byte) bool { return bytes.Equal(t, id) }) {
		return x
	}
	if _, encoded := lookup(ms, "UaEncoding"); encoded {
		return x
	}
	return withoutMember(ms, "UaTypeId")
}

// withTypeID is a structure, or the structures of an array, with the UaTypeId id
// where they have none. {} in an array is the default value of an
// ExtensionObject (OPC 10000-6 §5.4.2.16), the one of a scalar field the
// structure of the DataType.
func withTypeID(x json.RawMessage, id []byte) json.RawMessage {
	if kind(x) == '[' {
		return each(x, func(x json.RawMessage) json.RawMessage { return structureWithTypeID(x, id, false) })
	}
	return structureWithTypeID(x, id, true)
}

func structureWithTypeID(x json.RawMessage, id []byte, scalar bool) json.RawMessage {
	if kind(x) != '{' {
		return x
	}
	ms, err := objectMembers(x, math.MaxInt32)
	if err != nil || (len(ms) == 0 && !scalar) {
		return x
	}
	if _, ok := lookup(ms, "UaTypeId"); ok || legacyStructure(ms) {
		return x
	}
	out := append([]byte(`{"UaTypeId":`), id...)
	if len(ms) > 0 {
		out = append(out, ',')
	}
	return append(out, x[1:]...)
}

// legacyStructure reports whether ms are only members of the ExtensionObject of
// OPC 10000-6 1.04 (Annex H).
func legacyStructure(ms []member) bool {
	_, ok := lookup(ms, "TypeId")
	return ok && !slices.ContainsFunc(ms, func(m member) bool {
		return m.key != "TypeId" && m.key != "Encoding" && m.key != "Body"
	})
}

// withoutTypes is a value without any UaType and UaTypeId, which are no names
// of structure fields (OPC 10000-6 §5.4.6).
func withoutTypes(x json.RawMessage) json.RawMessage {
	switch kind(x) {
	case '[':
		return each(x, withoutTypes)
	case '{':
		ms, _ := objectMembers(x, math.MaxInt32)
		out := slices.DeleteFunc(ms, func(m member) bool { return m.key == "UaType" || m.key == "UaTypeId" })
		for i := range out {
			out[i].val = withoutTypes(out[i].val)
		}
		return withoutMember(out, "")
	}
	return x
}

// enumOf returns the definition of the Enumeration DataType of a field in its
// DataSetMetaData, nil if it has none.
func enumOf(md *ua.DataSetMetaDataType, f *ua.FieldMetaData) *ua.EnumDefinition {
	for _, d := range md.EnumDataTypes {
		if d != nil && d.DataTypeID != nil && f.DataType != nil && d.DataTypeID.Equal(f.DataType) && ua.TypeID(d.BuiltInType) == ua.TypeIDInt32 {
			return d.EnumDefinition
		}
	}
	return nil
}

// verboseEnum writes the value of an Enumeration as <name>_<value>, one without
// a name as a String (OPC 10000-6 §5.4.4.2).
func verboseEnum(x json.RawMessage, def *ua.EnumDefinition) json.RawMessage {
	n := string(x)
	for _, f := range def.Fields {
		if f != nil && strconv.FormatInt(f.Value, 10) == n {
			b, _ := json.Marshal(f.Name + "_" + n)
			return b
		}
	}
	return json.RawMessage(strconv.Quote(n))
}

// enumNumber is the number of an Enumeration in either encoding.
func enumNumber(x json.RawMessage) json.RawMessage {
	if kind(x) != '"' {
		return x
	}
	var s string
	_ = json.Unmarshal(x, &s) // a String of a valid document
	n := s[strings.LastIndexByte(s, '_')+1:]
	if _, err := strconv.ParseInt(n, 10, 32); err != nil {
		return x
	}
	return json.RawMessage(n)
}
