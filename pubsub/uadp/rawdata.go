// SPDX-License-Identifier: MIT

package uadp

import (
	"fmt"
	"reflect"
	"sync"
	"time"

	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/ua"
)

// The RawData field encoding (Part 14 §7.2.4.5.11) writes the fields of a
// DataSet like the fields of a Structure (Part 6 §5.2.6), typed by the
// DataSetMetaData (rawtypes.go), each padded with zero bytes to its largest
// size:
//
//   - a scalar is its value in the binary encoding of its DataType;
//   - an array is the Int32 number of its elements and the elements; a matrix
//     is the Int32 number of its dimensions, the dimensions and the elements
//     (Part 6 §5.2.5). Behind them is the room of the elements up to the
//     ArrayDimensions;
//   - behind a String or ByteString is the room up to its MaxStringLength;
//   - a Structure is its body, without the ExtensionObject around it. The
//     fields that are not present of one with optional fields, and what the
//     selected field of a Union is shorter than the longest one, are zero
//     bytes;
//   - the two ByteStrings of an OptionSet Structure have the length its
//     highest bit needs.
//
// What has no bound in the DataSetMetaData has no padding; CheckRawData says
// so.

// maxRawDimensions bounds the dimensions of a RawData array, as the ua
// decoder bounds those of a Variant.
const maxRawDimensions = 32

// maxRawSize bounds the padding of a message that is encoded, and the sizes
// rawTypes computes.
const maxRawSize = 64 << 20

// writeRawField writes the RawData encoding of field i. rt.md may be nil.
func (rt *rawTypes) writeRawField(b *ua.Buffer, i int, f *message.Field) error {
	rf, err := rt.field(i)
	if err != nil {
		return err
	}
	if f != nil && f.Value != nil && isBad(f.Value.Status) {
		// "Default value for the DataType" (§6.2.4.2 Table 34).
		err = rf.writeDefault(b)
	} else {
		err = rf.write(b, fieldVariant(f))
	}
	if err != nil {
		return wrapField(i, err)
	}
	return nil
}

func isBad(s ua.StatusCode) bool { return uint32(s)&0x80000000 != 0 }

func (rf *rawField) write(b *ua.Buffer, v *ua.Variant) error {
	if v == nil || v.Type() == ua.TypeIDNull {
		return malformed("RawData cannot encode a null value")
	}
	if rf.typ == nil {
		// No metadata: the value says what it is.
		rf = &rawField{typ: &rawType{id: v.Type(), size: -1}, size: -1}
		if v.IsArray() {
			rf.dims = max(len(v.ArrayDimensions()), 1)
		}
	}
	if rf.typ.id == ua.TypeIDVariant && rf.dims == 0 {
		// A field of DataType BaseDataType is a Variant.
		b.WriteStruct(v)
		return nil
	}
	if v.Type() != rf.typ.id {
		return malformed("RawData field of type %d with a value of type %d", rf.typ.id, v.Type())
	}
	if rf.dims == 0 {
		if v.IsArray() {
			return malformed("RawData scalar field with an array value")
		}
		return rf.writeLeaf(b, v.Value())
	}
	if !v.IsArray() {
		return malformed("RawData array field with a scalar value")
	}
	dims := v.ArrayDimensions()
	if len(dims) == 0 {
		dims = []int32{v.ArrayLength()}
	}
	if len(dims) != rf.dims {
		return malformed("RawData field with %d dimensions, the value has %d", rf.dims, len(dims))
	}
	if rf.dims > 1 {
		b.WriteInt32(int32(rf.dims))
	}
	for i, d := range dims {
		if d < 0 {
			return malformed("RawData cannot encode a null array")
		}
		if err := rf.checkDimension(i, uint32(d)); err != nil {
			return err
		}
		b.WriteInt32(d)
	}
	leaves, err := flatten(reflect.ValueOf(v.Value()), len(dims), nil)
	if err != nil {
		return err
	}
	if len(leaves) != int(v.ArrayLength()) {
		return malformed("array of %d elements for dimensions %v", len(leaves), dims)
	}
	for _, x := range leaves {
		if err := rf.writeLeaf(b, x); err != nil {
			return err
		}
	}
	return writePadding(b, rf.room(int64(len(leaves))))
}

// checkDimension checks the length of dimension i against the ArrayDimensions.
func (rf *rawField) checkDimension(i int, d uint32) error {
	if rf.maxDims != nil && rf.maxDims[i] != 0 && d > rf.maxDims[i] {
		return malformed("dimension %d of %d elements, at most %d", i, d, rf.maxDims[i])
	}
	return nil
}

// room returns the bytes of padding behind an array of n elements, 0 without
// a bound.
func (rf *rawField) room(n int64) int64 {
	if rf.size < 0 {
		return 0
	}
	return max(rf.size-rf.prefix()-n*rf.elemSize(), 0)
}

// writePadding writes n zero bytes.
func writePadding(b *ua.Buffer, n int64) error {
	if int64(b.Len())+n > maxRawSize {
		return malformed("RawData padding of %d bytes", n)
	}
	if n > 0 {
		b.Write(make([]byte, n))
	}
	return nil
}

// flatten returns the elements of a (nested) slice of depth dimensions.
func flatten(v reflect.Value, depth int, out []any) ([]any, error) {
	if depth == 0 {
		return append(out, v.Interface()), nil
	}
	if v.Kind() != reflect.Slice {
		return nil, malformed("array value of %s", v.Type())
	}
	var err error
	for i := 0; i < v.Len(); i++ {
		if out, err = flatten(v.Index(i), depth-1, out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// writeLeaf writes one value; its type matches rf.typ.id (checked on the
// Variant).
func (rf *rawField) writeLeaf(b *ua.Buffer, x any) error {
	switch v := x.(type) {
	case bool:
		b.WriteBool(v)
	case int8:
		b.WriteInt8(v)
	case uint8:
		b.WriteUint8(v)
	case int16:
		b.WriteInt16(v)
	case uint16:
		b.WriteUint16(v)
	case int32:
		b.WriteInt32(v)
	case uint32:
		b.WriteUint32(v)
	case int64:
		b.WriteInt64(v)
	case uint64:
		b.WriteUint64(v)
	case float32:
		b.WriteFloat32(v)
	case float64:
		b.WriteFloat64(v)
	case ua.StatusCode:
		b.WriteUint32(uint32(v))
	case time.Time:
		b.WriteTime(v)
	case string:
		b.WriteString(v)
		return rf.padString(b, len(v))
	case ua.XMLElement:
		b.WriteString(string(v))
	case []byte:
		b.WriteByteString(v)
		return rf.padString(b, len(v))
	case *ua.ExtensionObject:
		return rf.writeStructure(b, v)
	case *ua.GUID, *ua.NodeID, *ua.ExpandedNodeID, *ua.QualifiedName, *ua.LocalizedText,
		*ua.DataValue, *ua.Variant, *ua.DiagnosticInfo:
		b.WriteStruct(v)
	default:
		return malformed("RawData value of type %T", x)
	}
	return nil
}

// padString writes the zero padding of a String or ByteString of n bytes up
// to MaxStringLength.
func (rf *rawField) padString(b *ua.Buffer, n int) error {
	if rf.maxLen == 0 {
		return nil
	}
	if n > int(rf.maxLen) {
		return malformed("RawData string of %d bytes, MaxStringLength is %d", n, rf.maxLen)
	}
	return writePadding(b, int64(rf.maxLen)-int64(n))
}

// writeStructure writes the body of a Structure with its padding.
func (rf *rawField) writeStructure(b *ua.Buffer, eo *ua.ExtensionObject) error {
	body, ok := ua.UndecodedBody(eo)
	if !ok {
		if eo == nil || eo.Value == nil {
			return malformed("RawData structure without a value")
		}
		if body, ok = eo.Value.([]byte); !ok {
			eb := ua.NewBuffer(nil)
			eb.WriteStruct(eo.Value)
			if eb.Error() != nil {
				return malformed("RawData structure: %v", eb.Error())
			}
			body = eb.Bytes()
		}
	}
	if !rf.typ.described() {
		if rf.typ.size >= 0 && int64(len(body)) != rf.typ.size {
			return malformed("RawData structure of %d bytes, its DataType has %d", len(body), rf.typ.size)
		}
		b.Write(body)
		return nil
	}
	in := ua.NewBuffer(body)
	c := rawCopy{in: in, out: b, pad: true}
	if err := c.element(rf); err != nil {
		return err
	}
	if in.Len() != 0 {
		return malformed("%d bytes behind the RawData structure", in.Len())
	}
	return nil
}

// writeDefault writes the default value of a field: zero, empty and, in all
// elements of a matrix, which has no empty one (Part 6 §5.2.2.16).
func (rf *rawField) writeDefault(b *ua.Buffer) error {
	if rf.size < 0 {
		return unsupported("RawData default value of a field without a fixed size")
	}
	if int64(b.Len())+rf.size > maxRawSize {
		return malformed("RawData field of %d bytes", rf.size)
	}
	rf.appendDefault(b)
	return nil
}

func (rf *rawField) appendDefault(b *ua.Buffer) {
	if rf.dims == 1 {
		b.Write(make([]byte, rf.size))
		return
	}
	if rf.dims == 0 {
		rf.appendDefaultElement(b)
		return
	}
	b.WriteInt32(int32(rf.dims))
	n := 1
	for _, d := range rf.maxDims {
		b.WriteInt32(int32(d))
		n *= int(d)
	}
	elem := ua.NewBuffer(nil)
	rf.appendDefaultElement(elem)
	for range n {
		b.Write(elem.Bytes())
	}
}

func (rf *rawField) appendDefaultElement(b *ua.Buffer) {
	t := rf.typ
	if rf.exact {
		b.WriteUint32(rf.maxLen)
		b.Write(make([]byte, rf.maxLen))
		return
	}
	if !t.described() || t.def == ua.StructureTypeUnion {
		b.Write(make([]byte, rf.elemSize()))
		return
	}
	if t.def == ua.StructureTypeStructureWithOptionalFields {
		b.WriteUint32(0)
	}
	for _, f := range t.fields {
		if f.optional {
			b.Write(make([]byte, f.size))
		} else {
			f.appendDefault(b)
		}
	}
}

// readRawField reads field i of the DataSetMetaData.
func (rt *rawTypes) readRawField(b *ua.Buffer, i int) (*ua.Variant, error) {
	rf, err := rt.field(i)
	if err != nil {
		return nil, err
	}
	v, err := rf.read(b, rt.ns != nil)
	if err != nil {
		return nil, wrapField(i, err)
	}
	return v, nil
}

// read reads a RawData value. It rebuilds the binary encoding of the value
// as a Variant and decodes that, so that RawData fields decode to exactly the
// values the Variant encoding produces. With foreign the indexes in it are yet
// to be mapped.
func (rf *rawField) read(b *ua.Buffer, foreign bool) (*ua.Variant, error) {
	if rf.typ.id == ua.TypeIDVariant && rf.dims == 0 {
		v := new(ua.Variant)
		b.ReadStruct(v)
		if b.Error() != nil {
			return nil, malformed("%v", b.Error())
		}
		return v, nil
	}

	vb := ua.NewBuffer(make([]byte, 0, 16))
	c := rawCopy{in: b, out: vb}
	if rf.dims == 0 {
		vb.WriteUint8(uint8(rf.typ.id))
		if err := rf.readLeaf(&c); err != nil {
			return nil, err
		}
	} else {
		dims, count, err := c.dimensions(rf)
		if err != nil {
			return nil, err
		}
		mask := uint8(rf.typ.id) | ua.VariantArrayValues
		if rf.dims > 1 {
			mask |= ua.VariantArrayDimensions
			for i, d := range dims {
				// The ArrayDimensions of a Variant are at least 1
				// (ua.Variant.Decode rejects others).
				if d <= 0 {
					return nil, malformed("dimension %d of %d elements", i, d)
				}
			}
		}
		vb.WriteUint8(mask)
		vb.WriteInt32(int32(count))
		for range count {
			if err := rf.readLeaf(&c); err != nil {
				return nil, err
			}
		}
		if err := c.skip(rf.room(count)); err != nil {
			return nil, err
		}
		if rf.dims > 1 {
			vb.WriteInt32(int32(len(dims)))
			for _, d := range dims {
				vb.WriteInt32(d)
			}
		}
	}
	if vb.Error() != nil {
		return nil, malformed("%v", vb.Error())
	}
	v := new(ua.Variant)
	rb := ua.NewBuffer(vb.Bytes())
	if foreign {
		rb.KeepForeignTypes()
	}
	if rb.ReadStruct(v); rb.Error() != nil {
		return nil, malformed("%v", rb.Error())
	}
	return v, nil
}

// readLeaf reads one element and appends its Variant encoding to c.out.
func (rf *rawField) readLeaf(c *rawCopy) error {
	if rf.typ.id != ua.TypeIDExtensionObject {
		return c.element(rf)
	}
	body := ua.NewBuffer(nil)
	if err := (&rawCopy{in: c.in, out: body}).element(rf); err != nil {
		return err
	}
	enc := rf.typ.encodingID()
	if enc == nil {
		return unsupported("RawData structure without a DefaultEncodingId")
	}
	c.out.WriteStruct(&ua.ExtensionObject{EncodingMask: ua.ExtensionObjectBinary, TypeID: enc, Value: body.Bytes()})
	return nil
}

// rawCopy copies values between the binary encoding of Part 6 and that of
// RawData: pad adds the padding to out, else the padding of in is dropped.
type rawCopy struct {
	in, out *ua.Buffer
	pad     bool
}

// skip adds or drops n bytes of padding.
func (c *rawCopy) skip(n int64) error {
	if c.pad {
		return writePadding(c.out, n)
	}
	if n > int64(c.in.Len()) {
		return malformed("RawData padding of %d bytes, %d left", n, c.in.Len())
	}
	c.in.ReadN(int(max(n, 0)))
	return nil
}

// dimensions reads the dimensions of an array or a matrix and returns them
// with the number of elements, which the bytes left bound: every element takes
// at least one. A null array has none.
func (c *rawCopy) dimensions(rf *rawField) ([]int32, int64, error) {
	if rf.dims > 1 {
		if n := c.in.ReadInt32(); c.in.Error() == nil && int(n) != rf.dims {
			return nil, 0, malformed("RawData matrix of %d dimensions, %d in the DataSetMetaData", n, rf.dims)
		}
	}
	limit := int64(min(c.in.Len(), ua.MaxVariantArrayLength))
	dims := make([]int32, rf.dims)
	count := int64(1)
	for i := range dims {
		d := c.in.ReadInt32()
		if c.in.Error() != nil {
			return nil, 0, malformed("truncated array dimensions")
		}
		if d > 0 {
			if err := rf.checkDimension(i, uint32(d)); err != nil {
				return nil, 0, err
			}
		}
		dims[i] = d
		// "If any of the dimensions are <= 0 no values are encoded"
		// (Part 6 §5.2.5 Table 28).
		if count *= int64(max(d, 0)); count > limit {
			return nil, 0, malformed("array of more than %d elements", limit)
		}
	}
	return dims, count, nil
}

// value copies a field of a Structure, an array with its length.
func (c *rawCopy) value(rf *rawField) error {
	if rf.dims == 0 {
		return c.element(rf)
	}
	dims, count, err := c.dimensions(rf)
	if err != nil {
		return err
	}
	if rf.dims > 1 {
		c.out.WriteInt32(int32(rf.dims))
	}
	for _, d := range dims {
		c.out.WriteInt32(d)
	}
	for range count {
		if err := c.element(rf); err != nil {
			return err
		}
	}
	return c.skip(rf.room(count))
}

// element copies a scalar or an element of an array.
func (c *rawCopy) element(rf *rawField) error {
	switch t := rf.typ; {
	case t.described():
		return c.structure(t)
	case t.id == ua.TypeIDExtensionObject && t.goType == nil:
		return unsupported("RawData structure of unknown DataType")
	case t.id == ua.TypeIDExtensionObject:
		// Its length: what its ExtensionObjects hold is decoded later.
		body := ua.NewBuffer(c.in.Bytes())
		body.KeepForeignTypes()
		if body.ReadStruct(reflect.New(t.goType).Interface()); body.Error() != nil {
			return malformed("RawData structure: %v", body.Error())
		}
		if body.Pos() == 0 {
			// The bytes left bound the elements of an array.
			return unsupported("RawData structure without content")
		}
		c.out.Write(c.in.ReadN(body.Pos()))
		return nil
	}
	rest := c.in.Bytes()
	start := c.in.Pos()
	strLen := 0
	switch rf.typ.id {
	case ua.TypeIDString, ua.TypeIDByteString, ua.TypeIDXMLElement:
		if n := c.in.ReadUint32(); n != 0xffffffff {
			if n > uint32(c.in.Len()) {
				return malformed("string of %d bytes, %d left", n, c.in.Len())
			}
			c.in.ReadN(int(n))
			strLen = int(n)
		}
	case ua.TypeIDNodeID:
		c.in.ReadStruct(new(ua.NodeID))
	case ua.TypeIDExpandedNodeID:
		c.in.ReadStruct(new(ua.ExpandedNodeID))
	case ua.TypeIDQualifiedName:
		c.in.ReadStruct(new(ua.QualifiedName))
	case ua.TypeIDLocalizedText:
		c.in.ReadStruct(new(ua.LocalizedText))
	case ua.TypeIDDataValue:
		c.in.ReadStruct(new(ua.DataValue))
	case ua.TypeIDVariant:
		c.in.ReadStruct(new(ua.Variant))
	case ua.TypeIDDiagnosticInfo:
		c.in.ReadStruct(new(ua.DiagnosticInfo))
	default:
		c.in.ReadN(int(rf.typ.size))
	}
	if c.in.Error() != nil {
		return malformed("RawData value: %v", c.in.Error())
	}
	b := rest[:c.in.Pos()-start]
	if rf.maxLen == 0 {
		c.out.Write(b)
		return nil
	}
	if strLen > int(rf.maxLen) {
		return malformed("RawData string of %d bytes, MaxStringLength is %d", strLen, rf.maxLen)
	}
	if rf.exact && c.pad {
		// The ByteStrings of an OptionSet always have their length.
		c.out.WriteUint32(rf.maxLen)
		b = b[4:]
	}
	c.out.Write(b)
	return c.skip(int64(rf.maxLen) - int64(strLen))
}

// structure copies a Structure by its StructureDefinition.
func (c *rawCopy) structure(t *rawType) error {
	switch t.def {
	case ua.StructureTypeUnion:
		n := c.in.ReadUint32()
		if c.in.Error() != nil || uint64(n) > uint64(len(t.fields)) {
			return malformed("SwitchField %d of a Union of %d fields", n, len(t.fields))
		}
		c.out.WriteUint32(n)
		var used int64
		if n > 0 {
			f := t.fields[n-1]
			if err := c.value(f); err != nil {
				return err
			}
			used = f.size
		}
		if t.size < 0 {
			return nil
		}
		return c.skip(t.size - 4 - used)
	case ua.StructureTypeStructureWithOptionalFields:
		mask := c.in.ReadUint32()
		if c.in.Error() != nil || uint64(mask)>>t.optional != 0 {
			return malformed("EncodingMask 0x%08x of a Structure with %d optional fields", mask, t.optional)
		}
		c.out.WriteUint32(mask)
		for _, f := range t.fields {
			var err error
			switch {
			case !f.optional || mask&1 != 0:
				err = c.value(f)
			default:
				err = c.skip(max(f.size, 0))
			}
			if err != nil {
				return err
			}
			if f.optional {
				mask >>= 1
			}
		}
		return nil
	default:
		for _, f := range t.fields {
			if err := c.value(f); err != nil {
				return err
			}
		}
		return nil
	}
}

// structTypes caches the Go type of Structure DataTypes by NodeId. It holds
// only the NodeIds that have a registered type, so the NodeIds the
// DataSetMetaData of a peer names do not add to it.
var structTypes sync.Map // string -> reflect.Type

// structTypeOf returns the Go type of the structure DataType dt: the type
// registered for the DataType NodeId, or for the DefaultEncodingId of its
// StructureDefinition.
func structTypeOf(dt *ua.NodeID, def *ua.StructureDefinition) reflect.Type {
	if t := lookupStructType(dt); t != nil || def == nil || def.DefaultEncodingID == nil {
		return t
	}
	return lookupStructType(def.DefaultEncodingID)
}

// lookupStructType finds the Go type registered for a DataType or encoding
// NodeId. The ua package resolves both kinds of NodeId for the JSON
// ExtensionObject (UaTypeId); an empty JSON ExtensionObject of that type is
// the only exported way to ask it. A NodeId without a registered type is
// asked again on every lookup and not cached.
func lookupStructType(id *ua.NodeID) reflect.Type {
	key := id.String()
	if t, ok := structTypes.Load(key); ok {
		return t.(reflect.Type)
	}
	var eo ua.ExtensionObject
	if err := ua.DecodeJSON(fmt.Appendf(nil, `{"UaTypeId":%q}`, key), &eo); err == nil && eo.Value != nil {
		if rt := reflect.TypeOf(eo.Value); rt.Kind() == reflect.Pointer && rt.Elem().Kind() == reflect.Struct {
			structTypes.Store(key, rt.Elem())
			return rt.Elem()
		}
	}
	return nil
}
