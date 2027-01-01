// SPDX-License-Identifier: MIT

package ua

import (
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"reflect"
	"strings"
	"time"

	"github.com/otfabric/go-opcua/errors"
)

var (
	// MaxVariantArrayLength sets a limit on the number of elements in array.
	MaxVariantArrayLength = 0xffff
)

// maxVariantArrayDimensions is the largest number of dimensions the decoders
// accept for a Variant (binary, JSON and XML). Every dimension is a level of
// nested Go slices, with a slice type of its own, so the number must not be
// left to the sender: a few kilobytes of dimensions of length 1 would
// otherwise cost a recursion and a new type per dimension.
const maxVariantArrayDimensions = 32

const (
	// VariantArrayDimensions flags whether the array has more than one dimension.
	VariantArrayDimensions = 0x40

	// VariantArrayValues flags whether the value is an array.
	VariantArrayValues = 0x80
)

// ByteArray encodes a byte array as an OPC/UA array of Byte.
type ByteArray []byte

// Variant is a union of the built-in types.
//
// The value of a Variant that is encoded is not a Variant, but it may be an
// array of Variants.
//
// Specification: Part 6, 5.1.2 Table 1 and 5.2.2.16.
type Variant struct {
	// mask contains the type and the array flags
	// bits 0:5: built-in type id 1-25
	// bit 6: array dimensions
	// bit 7: array values
	mask byte

	// arrayLength is the number of elements in the array.
	// This field is only present if the 'array values'
	// flag is set.
	//
	// Multi-dimensional arrays are encoded as a one-dimensional array and this
	// field specifies the total number of elements. The original array can be
	// reconstructed from the dimensions that are encoded after the value
	// field.
	arrayLength int32

	// arrayDimensionsLength is the number of dimensions.
	// This field is only present if the 'array dimensions' flag
	// is set.
	arrayDimensionsLength int32

	// arrayDimensions is the size for each dimension.
	// This field is only present if the 'array dimensions' flag
	// is set.
	arrayDimensions []int32

	value interface{}
}

// NewVariant returns a Variant with the value v.
//
// The value of a Variant is not a Variant on the wire (Part 6 §5.2.2.16): a
// Variant made of a *Variant encodes as that Variant.
func NewVariant(v interface{}) (*Variant, error) {
	va := &Variant{}
	if !isBuiltinType(v) {
		return nil, fmt.Errorf("%w: %s", errors.ErrUnsupportedType, reflect.ValueOf(v).Type().Name())
	}
	if err := va.set(v); err != nil {
		return nil, err
	}
	return va, nil
}

func MustVariant(v interface{}) *Variant {
	va, err := NewVariant(v)
	if err != nil {
		panic(err)
	}
	return va
}

// EncodingMask returns the encoding mask; that of a nil Variant is the one of
// a null Variant.
func (m *Variant) EncodingMask() byte {
	if m == nil {
		return 0
	}
	return m.mask
}

// Type returns the type id of the value.
func (m *Variant) Type() TypeID {
	return TypeID(m.EncodingMask() & 0x3f)
}

func (m *Variant) setType(t TypeID) {
	m.mask |= byte(t & 0x3f)
}

// Has returns whether given encoding mask bits are set.
func (m *Variant) Has(mask byte) bool {
	return m.EncodingMask()&mask == mask
}

// IsArray returns true if the variant value is an array (one- or multi-dimensional).
func (m *Variant) IsArray() bool {
	return m.Has(VariantArrayValues)
}

// ArrayLength returns the total number of elements for one and multi-dimensional
// array values.
func (m *Variant) ArrayLength() int32 {
	if m == nil {
		return 0
	}
	return m.arrayLength
}

// ArrayDimensions returns the dimensions of multi-dimensional arrays.
func (m *Variant) ArrayDimensions() []int32 {
	if m == nil {
		return nil
	}
	return m.arrayDimensions
}

// Value returns the value, nil for a nil Variant, as a DataValue without a
// value has it.
func (m *Variant) Value() interface{} {
	if m == nil {
		return nil
	}
	return m.value
}

// VariantAs returns the variant value as the given type.
// It returns an error if the value cannot be converted to the requested type.
func VariantAs[T any](v *Variant) (T, error) {
	val, ok := v.Value().(T)
	if !ok {
		var zero T
		return zero, fmt.Errorf("%w: got %T, want %T", errors.ErrUnsupportedType, v.Value(), zero)
	}
	return val, nil
}

// unwrapped returns the Variant that m encodes as: "The value shall not be a
// Variant but it could be an array of Variants" (Part 6 §5.2.2.16), so a
// Variant that holds one encodes as the Variant it holds, nil being the null
// Variant.
func (m *Variant) unwrapped() *Variant {
	for m != nil && m.Type() == TypeIDVariant && !m.Has(VariantArrayValues) {
		m, _ = m.value.(*Variant)
	}
	return m
}

// Decode implements the codec interface.
func (m *Variant) Decode(b []byte) (int, error) { return decodeAll(m, b) }

func (m *Variant) reset() { *m = Variant{} }

func (m *Variant) decodeDepth(b []byte, depth int, left *int) (int, error) {
	return decodeNested(m, b, depth, left)
}

func (m *Variant) readBinary(b *Buffer) {
	if !b.enter(variantMemory) {
		return
	}
	m.readFields(b)
	b.leave()
}

func (m *Variant) readFields(b *Buffer) {
	m.mask = b.ReadUint8()

	// a null value specifies that no other fields are encoded
	if m.Type() == TypeIDNull {
		return
	}

	// check the type
	if m.Type() > TypeIDDiagnosticInfo {
		b.err = fmt.Errorf("%w: id=%d", errors.ErrUnsupportedType, m.Type())
		return
	}

	// "The value shall not be a Variant but it could be an array of
	// Variants" (Part 6 §5.2.2.16).
	if m.Type() == TypeIDVariant && !m.Has(VariantArrayValues) {
		b.err = fmt.Errorf("ua: binary: the value of a Variant is a Variant: %w", StatusBadDecodingError)
		return
	}

	// read single value and return. ArrayDimensions are only encoded for
	// an array (Part 6 §5.2.2.16): a scalar does not read them, so its mask
	// does not keep the bit either, or Encode would write dimensions that
	// were never read.
	if !m.Has(VariantArrayValues) {
		m.mask &^= VariantArrayDimensions
		m.value = readScalar(b, m.Type())
		return
	}

	// get total array length (flattened for multi-dimensional arrays)
	m.arrayLength = b.ReadInt32()

	// read flattened array elements
	n := int(m.arrayLength)
	// -1 means a null array; any other negative length is malformed.
	// Cap positive lengths to avoid huge allocations / MakeSlice panics.
	if n < -1 || n > MaxVariantArrayLength {
		b.err = StatusBadEncodingLimitsExceeded
		return
	}
	// An element of every built-in type takes at least one byte, so an
	// array is never longer than the bytes that follow its length. A
	// length the remaining input cannot hold is refused before the array
	// is allocated.
	if n > b.Len() {
		b.err = io.ErrUnexpectedEOF
		return
	}
	if n > 0 {
		if b.err = takeMemory(b.budget(), n, decodedSize(variantTypeIDToType[m.Type()])); b.err != nil {
			return
		}
	}

	vals := readElements(b, m.Type(), n)
	switch {
	case n == -1:
		m.value = vals
	case b.err != nil && n > 0:
		return
	}

	// check for dimensions of multi-dimensional array
	if m.Has(VariantArrayDimensions) {
		m.arrayDimensionsLength = b.ReadInt32()
		if m.arrayDimensionsLength < 0 || m.arrayDimensionsLength > maxVariantArrayDimensions {
			b.err = StatusBadEncodingLimitsExceeded
			return
		}
		m.arrayDimensions = make([]int32, m.arrayDimensionsLength)
		for i := range m.arrayDimensions {
			m.arrayDimensions[i] = b.ReadInt32()
			if b.err != nil {
				return
			}
			if m.arrayDimensions[i] < 1 {
				b.err = StatusBadEncodingLimitsExceeded
				return
			}
		}
	}

	// return early if there is an error since the rest of the code
	// depends on the assumption that the array dimensions were read
	// correctly.
	if b.err != nil {
		return
	}

	// validate that the total number of elements
	// matches the product of the array dimensions
	if m.arrayDimensionsLength > 0 {
		// The product is formed in 64 bits and never beyond the array
		// length: in 32 bits it wraps around, and dimensions such as
		// 65536 x 65536 x n would pass for an empty array.
		count := int64(1)
		for i := range m.arrayDimensions {
			count *= int64(m.arrayDimensions[i])
			if count > int64(MaxVariantArrayLength) {
				b.err = errUnbalancedSlice
				return
			}
		}
		if count != int64(m.arrayLength) {
			b.err = errUnbalancedSlice
			return
		}
	}

	// handle one-dimensional arrays
	if m.arrayDimensionsLength < 2 {
		m.value = vals
		return
	}

	// handle multi-dimensional arrays
	if b.err = takeMemory(b.budget(), splitSlices(m.arrayDimensions, n), splitMemory); b.err != nil {
		return
	}
	// convert dimensions to []int to avoid lots of type casts
	dims := make([]int, len(m.arrayDimensions))
	for i := range m.arrayDimensions {
		dims[i] = int(m.arrayDimensions[i])
	}
	m.value = split(0, 0, n, dims, reflect.ValueOf(vals)).Interface()
}

// split recursively creates a multi-dimensional array from a set of values
// and some given dimensions.
func split(level, i, j int, dims []int, vals reflect.Value) reflect.Value {
	if level == len(dims)-1 {
		a := vals.Slice(i, j)
		// fmt.Printf("split: level:%d i:%d j:%d dims:%v a:%#v\n", level, i, j, dims, a.Interface())
		return a
	}

	// split next level
	var elems []reflect.Value
	if vals.Len() > 0 {
		step := (j - i) / dims[level]
		for ; i < j; i += step {
			elems = append(elems, split(level+1, i, i+step, dims, vals))
		}
	} else {
		for k := 0; k < dims[level]; k++ {
			elems = append(elems, split(level+1, 0, 0, dims, vals))
		}
	}

	// now construct the typed slice, i.e. [](type of inner slice)
	innerT := elems[0].Type()
	a := reflect.MakeSlice(reflect.SliceOf(innerT), len(elems), len(elems))
	for k := range elems {
		a.Index(k).Set(elems[k])
	}
	// fmt.Printf("split: level:%d i:%d j:%d dims:%v a:%#v\n", level, i, j, dims, a.Interface())
	return a
}

// readScalar reads a value of the built-in type t.
func readScalar(b *Buffer, t TypeID) any {
	switch t {
	case TypeIDBoolean:
		return b.ReadBool()
	case TypeIDSByte:
		return b.ReadInt8()
	case TypeIDByte:
		return b.ReadUint8()
	case TypeIDInt16:
		return b.ReadInt16()
	case TypeIDUint16:
		return b.ReadUint16()
	case TypeIDInt32:
		return b.ReadInt32()
	case TypeIDUint32:
		return b.ReadUint32()
	case TypeIDInt64:
		return b.ReadInt64()
	case TypeIDUint64:
		return b.ReadUint64()
	case TypeIDFloat:
		return b.ReadFloat32()
	case TypeIDDouble:
		return b.ReadFloat64()
	case TypeIDString:
		return b.ReadString()
	case TypeIDDateTime:
		return b.ReadTime()
	case TypeIDGUID:
		return readPointer(b, new(GUID))
	case TypeIDByteString:
		return b.ReadBytes()
	case TypeIDXMLElement:
		return XMLElement(b.ReadString())
	case TypeIDNodeID:
		return readPointer(b, new(NodeID))
	case TypeIDExpandedNodeID:
		return readPointer(b, new(ExpandedNodeID))
	case TypeIDStatusCode:
		return StatusCode(b.ReadUint32())
	case TypeIDQualifiedName:
		return readPointer(b, new(QualifiedName))
	case TypeIDLocalizedText:
		return readPointer(b, new(LocalizedText))
	case TypeIDExtensionObject:
		return readPointer(b, new(ExtensionObject))
	case TypeIDDataValue:
		return readPointer(b, new(DataValue))
	default: // TypeIDDiagnosticInfo: the value is not a Variant
		return readPointer(b, new(DiagnosticInfo))
	}
}

// readElements reads n values of the built-in type t, -1 being the null array,
// into a slice.
func readElements(b *Buffer, t TypeID, n int) any {
	switch t {
	case TypeIDBoolean:
		return readSlice(b, n, (*Buffer).ReadBool)
	case TypeIDSByte:
		return readSlice(b, n, (*Buffer).ReadInt8)
	case TypeIDByte:
		if n < 0 {
			return ByteArray(nil)
		}
		return append(make(ByteArray, 0, n), b.ReadN(n)...)
	case TypeIDInt16:
		return readSlice(b, n, (*Buffer).ReadInt16)
	case TypeIDUint16:
		return readSlice(b, n, (*Buffer).ReadUint16)
	case TypeIDInt32:
		return readSlice(b, n, (*Buffer).ReadInt32)
	case TypeIDUint32:
		return readSlice(b, n, (*Buffer).ReadUint32)
	case TypeIDInt64:
		return readSlice(b, n, (*Buffer).ReadInt64)
	case TypeIDUint64:
		return readSlice(b, n, (*Buffer).ReadUint64)
	case TypeIDFloat:
		return readSlice(b, n, (*Buffer).ReadFloat32)
	case TypeIDDouble:
		return readSlice(b, n, (*Buffer).ReadFloat64)
	case TypeIDString:
		return readSlice(b, n, (*Buffer).ReadString)
	case TypeIDDateTime:
		return readSlice(b, n, (*Buffer).ReadTime)
	case TypeIDGUID:
		return readSlice(b, n, func(b *Buffer) *GUID { return readPointer(b, new(GUID)) })
	case TypeIDByteString:
		return readSlice(b, n, (*Buffer).ReadBytes)
	case TypeIDXMLElement:
		return readSlice(b, n, func(b *Buffer) XMLElement { return XMLElement(b.ReadString()) })
	case TypeIDNodeID:
		return readSlice(b, n, func(b *Buffer) *NodeID { return readPointer(b, new(NodeID)) })
	case TypeIDExpandedNodeID:
		return readSlice(b, n, func(b *Buffer) *ExpandedNodeID { return readPointer(b, new(ExpandedNodeID)) })
	case TypeIDStatusCode:
		return readSlice(b, n, func(b *Buffer) StatusCode { return StatusCode(b.ReadUint32()) })
	case TypeIDQualifiedName:
		return readSlice(b, n, func(b *Buffer) *QualifiedName { return readPointer(b, new(QualifiedName)) })
	case TypeIDLocalizedText:
		return readSlice(b, n, func(b *Buffer) *LocalizedText { return readPointer(b, new(LocalizedText)) })
	case TypeIDExtensionObject:
		return readSlice(b, n, func(b *Buffer) *ExtensionObject { return readPointer(b, new(ExtensionObject)) })
	case TypeIDDataValue:
		return readSlice(b, n, func(b *Buffer) *DataValue { return readPointer(b, new(DataValue)) })
	case TypeIDVariant:
		// Nesting is bounded by MaxBinaryNestingDepth (b carries the depth).
		return readSlice(b, n, func(b *Buffer) *Variant { return readPointer(b, new(Variant)) })
	default: // TypeIDDiagnosticInfo
		return readSlice(b, n, func(b *Buffer) *DiagnosticInfo { return readPointer(b, new(DiagnosticInfo)) })
	}
}

func readPointer[T binaryReader](b *Buffer, x T) T {
	readValue(b, x)
	return x
}

// readSlice reads n values. The first one that does not decode ends the
// array: nothing is decoded or allocated for the elements after it.
func readSlice[T any](b *Buffer, n int, read func(*Buffer) T) []T {
	if n < 0 {
		return nil
	}
	s := make([]T, n)
	for i := range s {
		if s[i] = read(b); b.err != nil {
			break
		}
	}
	return s
}

// Encode implements the codec interface.
func (m *Variant) Encode() ([]byte, error) { return m.encodeDepth(0) }

func (m *Variant) encodeDepth(depth int) ([]byte, error) { return encodeNested(m, depth) }

func (m *Variant) appendBinary(b []byte, depth int) ([]byte, error) {
	depth, err := nested(depth)
	if err != nil {
		return b, err
	}
	if m = m.unwrapped(); m == nil {
		// A nil pointer is the null Variant. Structures routinely leave
		// optional Variant fields unset, which must not crash the encoder.
		return append(b, 0), nil
	}
	b = append(b, m.mask)

	// a null value specifies that no other fields are encoded
	if m.Type() == TypeIDNull {
		return b, nil
	}

	if m.Has(VariantArrayValues) {
		b = appendUint32(b, uint32(m.arrayLength))
	}

	if b, err = appendVariantValue(b, m.value, depth); err != nil {
		return b, err
	}

	if m.Has(VariantArrayDimensions) {
		b = appendUint32(b, uint32(m.arrayDimensionsLength))
		for i := range m.arrayDimensionsLength {
			b = appendUint32(b, uint32(m.arrayDimensions[i]))
		}
	}
	return b, nil
}

// appendVariantValue appends the value of a Variant: a value of a built-in
// type, or the elements of an array of any number of dimensions.
func appendVariantValue(b []byte, v any, depth int) ([]byte, error) {
	switch x := v.(type) {
	case nil:
		// What is left of a Variant that did not decode.
		return b, fmt.Errorf("ua: binary: a Variant has a type but no value: %w", StatusBadEncodingError)
	case bool:
		return appendBool(b, x), nil
	case int8:
		return append(b, byte(x)), nil
	case byte:
		return append(b, x), nil
	case int16:
		return appendUint16(b, uint16(x)), nil
	case uint16:
		return appendUint16(b, x), nil
	case int32:
		return appendUint32(b, uint32(x)), nil
	case uint32:
		return appendUint32(b, x), nil
	case int64:
		return appendUint64(b, uint64(x)), nil
	case uint64:
		return appendUint64(b, x), nil
	case float32:
		return appendFloat32(b, x), nil
	case float64:
		return appendFloat64(b, x), nil
	case string:
		return appendString(b, x)
	case time.Time:
		return appendTime(b, x), nil
	case []byte: // one ByteString; an array of Byte is a ByteArray
		return appendByteString(b, x)
	case XMLElement:
		return appendString(b, string(x))
	case StatusCode:
		return appendUint32(b, uint32(x)), nil
	case *GUID:
		return x.appendBinary(b, depth)
	case *NodeID:
		return x.appendBinary(b, depth)
	case *ExpandedNodeID:
		return x.appendBinary(b, depth)
	case *QualifiedName:
		return x.appendBinary(b, depth)
	case *LocalizedText:
		return x.appendBinary(b, depth)
	case *ExtensionObject:
		return x.appendBinary(b, depth)
	case *DataValue:
		return x.appendBinary(b, depth)
	case *Variant:
		return x.appendBinary(b, depth)
	case *DiagnosticInfo:
		return x.appendBinary(b, depth)

	// The arrays that are common, without reflection.
	case ByteArray:
		return append(b, x...), nil
	case []bool:
		for _, e := range x {
			b = appendBool(b, e)
		}
		return b, nil
	case []int32:
		for _, e := range x {
			b = appendUint32(b, uint32(e))
		}
		return b, nil
	case []uint32:
		for _, e := range x {
			b = appendUint32(b, e)
		}
		return b, nil
	case []float32:
		for _, e := range x {
			b = appendFloat32(b, e)
		}
		return b, nil
	case []float64:
		for _, e := range x {
			b = appendFloat64(b, e)
		}
		return b, nil
	case []string:
		var err error
		for _, e := range x {
			if b, err = appendString(b, e); err != nil {
				return b, err
			}
		}
		return b, nil
	case []*Variant:
		return appendVariantArray(b, x, depth)
	case []*ExtensionObject:
		return appendVariantArray(b, x, depth)
	}

	val := reflect.ValueOf(v)
	if val.Kind() != reflect.Slice {
		return b, nil
	}
	var err error
	for i := range val.Len() {
		if b, err = appendVariantValue(b, val.Index(i).Interface(), depth); err != nil {
			return b, err
		}
	}
	return b, nil
}

func appendVariantArray[T binaryAppender](b []byte, s []T, depth int) ([]byte, error) {
	var err error
	for _, x := range s {
		if b, err = x.appendBinary(b, depth); err != nil {
			return b, err
		}
	}
	return b, nil
}

// errUnbalancedSlice indicates a multi-dimensional array has different
// number of elements on the same level.
var errUnbalancedSlice = errors.ErrUnbalancedArray

// sliceDim determines the element type, dimensions and the total length
// of a one or multi-dimensional slice.
//
// If the value is a nil slice then count is -1.
func sliceDim(val reflect.Value) (typ reflect.Type, dim []int32, count int32, err error) {
	// null type
	if val.Kind() == reflect.Invalid {
		return nil, nil, 0, nil
	}

	// https://reference.opcfoundation.org/v104/Core/docs/Part6/5.1.4/
	//
	// We default to treating a []byte as a ByteString which is sent as a length
	// encoded value. However, this makes it impossible to send a []byte as an
	// array of Byte. The ByteArray type alias supports sending a []byte as an
	// array of Byte.
	//
	// https://github.com/otfabric/go-opcua/issues/463
	if val.Type() == reflect.TypeOf([]byte{}) && val.Type() != reflect.TypeOf(ByteArray{}) {
		return val.Type(), nil, 1, nil
	}

	// element type
	if val.Kind() != reflect.Slice {
		return val.Type(), nil, 1, nil
	}

	// nil array
	if val.IsNil() {
		return val.Type().Elem(), nil, -1, nil
	}

	// empty array
	if val.Len() == 0 {
		return val.Type().Elem(), append([]int32{0}, dim...), 0, nil
	}

	// check that inner slices all have the same length
	// (a []byte element is one ByteString, not a dimension)
	if val.Index(0).Kind() == reflect.Slice && val.Type().Elem() != reflect.TypeOf([]byte{}) {
		for i := 0; i < val.Len(); i++ {
			if val.Index(i).Len() != val.Index(0).Len() {
				return nil, nil, 0, errUnbalancedSlice
			}
		}
	}

	// recurse to inner slice or element type
	typ, dim, count, err = sliceDim(val.Index(0))
	if err != nil {
		return nil, nil, 0, err
	}
	// ArrayLength and the dimensions are Int32 (Part 6 §5.2.2.16). Rows
	// that share one backing slice can make an array too long for an Int32
	// out of little memory, so the product is computed in 64 bits.
	total := int64(count) * int64(val.Len())
	if val.Len() > math.MaxInt32 || total > math.MaxInt32 {
		return nil, nil, 0, StatusBadEncodingLimitsExceeded
	}
	return typ, append([]int32{int32(val.Len())}, dim...), int32(total), nil
}

// set sets the value and updates the flags according to the type.
func (m *Variant) set(v interface{}) error {
	// set array length and dimensions if value is a slice
	et, dim, count, err := sliceDim(reflect.ValueOf(v))
	if err != nil {
		return err
	}

	switch {
	case len(dim) > 1:
		m.mask |= VariantArrayValues | VariantArrayDimensions
		m.arrayLength = count
		m.arrayDimensionsLength = int32(len(dim))
		m.arrayDimensions = dim

	case len(dim) > 0 || count == -1:
		m.mask |= VariantArrayValues
		m.arrayLength = count
		m.arrayDimensionsLength = 0
		m.arrayDimensions = nil
	}

	typeid, ok := variantTypeToTypeID[et]
	if !ok {
		typeid = TypeIDVariant
	}
	m.setType(typeid)
	m.value = v
	return nil
}

// String returns a human-readable representation of the variant value.
// For arrays, elements are comma-separated and enclosed in brackets.
func (m *Variant) String() string {
	return m.formatValue()
}

// formatValue formats a single or array variant value.
func (m *Variant) formatValue() string {
	if m.Value() == nil || m.Type() == TypeIDNull {
		return "null"
	}

	if m.Has(VariantArrayValues) {
		return m.formatArray()
	}

	return m.formatScalar(m.value)
}

// formatScalar formats a single scalar value.
func (m *Variant) formatScalar(v interface{}) string {
	switch x := v.(type) {
	case bool:
		if x {
			return "true"
		}
		return "false"
	case int8:
		return fmt.Sprintf("%d", x)
	case uint8:
		return fmt.Sprintf("%d", x)
	case int16:
		return fmt.Sprintf("%d", x)
	case uint16:
		return fmt.Sprintf("%d", x)
	case int32:
		return fmt.Sprintf("%d", x)
	case uint32:
		return fmt.Sprintf("%d", x)
	case int64:
		return fmt.Sprintf("%d", x)
	case uint64:
		return fmt.Sprintf("%d", x)
	case float32:
		return fmt.Sprintf("%g", x)
	case float64:
		return fmt.Sprintf("%g", x)
	case string:
		return x
	case time.Time:
		return x.UTC().Format(time.RFC3339Nano)
	case *GUID:
		if x == nil {
			return "null"
		}
		return x.String()
	case []byte:
		return hex.EncodeToString(x)
	case XMLElement:
		return string(x)
	case *NodeID:
		if x == nil {
			return "null"
		}
		return x.String()
	case *ExpandedNodeID:
		if x == nil {
			return "null"
		}
		return x.NodeID.String()
	case StatusCode:
		if d, ok := StatusCodes[x]; ok {
			return d.Name
		}
		return fmt.Sprintf("0x%08X", uint32(x))
	case *QualifiedName:
		if x == nil {
			return "null"
		}
		if x.NamespaceIndex == 0 {
			return x.Name
		}
		return fmt.Sprintf("%d:%s", x.NamespaceIndex, x.Name)
	case *LocalizedText:
		if x == nil {
			return "null"
		}
		return x.Text
	case *ExtensionObject:
		if x == nil {
			return "null"
		}
		if x.Value != nil {
			return fmt.Sprintf("%v", x.Value)
		}
		if x.TypeID == nil {
			return "null"
		}
		return fmt.Sprintf("ExtensionObject(TypeID=%s)", x.TypeID.NodeID)
	case *DataValue:
		if x == nil {
			return "null"
		}
		if x.Value != nil {
			return x.Value.String()
		}
		return "null"
	case *Variant:
		if x == nil {
			return "null"
		}
		return x.String()
	case *DiagnosticInfo:
		if x == nil {
			return "null"
		}
		return fmt.Sprintf("%v", x)
	default:
		return fmt.Sprintf("%v", v)
	}
}

// formatArray formats an array variant as "[elem1, elem2, ...]".
func (m *Variant) formatArray() string {
	val := reflect.ValueOf(m.value)
	if val.Kind() != reflect.Slice {
		return fmt.Sprintf("%v", m.value)
	}
	var parts []string
	for i := 0; i < val.Len(); i++ {
		parts = append(parts, m.formatScalar(val.Index(i).Interface()))
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

// scalarOf returns the value of m if it is a scalar of the Go type T, else the
// zero value: for another type, and for an array of any length, an empty and a
// null one as well.
func scalarOf[T any](m *Variant) T {
	var zero T
	if m.IsArray() {
		return zero
	}
	if v, ok := m.Value().(T); ok {
		return v
	}
	return zero
}

// Bool returns the boolean value if the type is Boolean.
func (m *Variant) Bool() bool {
	return scalarOf[bool](m)
}

// Float returns the float value if the type is one of the float types.
func (m *Variant) Float() float64 {
	if m.Type() == TypeIDFloat {
		return float64(scalarOf[float32](m))
	}
	return scalarOf[float64](m)
}

// Int returns the int value if the type is one of the int types.
func (m *Variant) Int() int64 {
	switch m.Type() {
	case TypeIDSByte:
		return int64(scalarOf[int8](m))
	case TypeIDInt16:
		return int64(scalarOf[int16](m))
	case TypeIDInt32:
		return int64(scalarOf[int32](m))
	default:
		return scalarOf[int64](m)
	}
}

// Uint returns the uint value if the type is one of the uint types.
func (m *Variant) Uint() uint64 {
	switch m.Type() {
	case TypeIDByte:
		return uint64(scalarOf[byte](m))
	case TypeIDUint16:
		return uint64(scalarOf[uint16](m))
	case TypeIDUint32:
		return uint64(scalarOf[uint32](m))
	default:
		return scalarOf[uint64](m)
	}
}

func (m *Variant) ByteArray() ByteArray {
	if m.ArrayLength() == 0 || len(m.ArrayDimensions()) > 0 {
		return nil
	}
	v, _ := m.Value().(ByteArray)
	return v
}

func (m *Variant) ByteString() []byte {
	return scalarOf[[]byte](m)
}

func (m *Variant) DataValue() *DataValue {
	return scalarOf[*DataValue](m)
}

func (m *Variant) DiagnosticInfo() *DiagnosticInfo {
	return scalarOf[*DiagnosticInfo](m)
}

func (m *Variant) ExpandedNodeID() *ExpandedNodeID {
	return scalarOf[*ExpandedNodeID](m)
}

func (m *Variant) ExtensionObject() *ExtensionObject {
	return scalarOf[*ExtensionObject](m)
}

func (m *Variant) GUID() *GUID {
	return scalarOf[*GUID](m)
}

func (m *Variant) LocalizedText() *LocalizedText {
	return scalarOf[*LocalizedText](m)
}

func (m *Variant) NodeID() *NodeID {
	if m.Type() == TypeIDExpandedNodeID {
		if e := scalarOf[*ExpandedNodeID](m); e != nil {
			return e.NodeID
		}
		return nil
	}
	return scalarOf[*NodeID](m)
}

func (m *Variant) QualifiedName() *QualifiedName {
	return scalarOf[*QualifiedName](m)
}

func (m *Variant) StatusCode() StatusCode {
	if m.IsArray() || m.Type() != TypeIDStatusCode {
		return StatusBadTypeMismatch
	}
	return scalarOf[StatusCode](m)
}

// Time returns the time value if the type is DateTime.
func (m *Variant) Time() time.Time {
	return scalarOf[time.Time](m)
}

func (m *Variant) Variant() *Variant {
	return scalarOf[*Variant](m)
}

func (m *Variant) XMLElement() XMLElement {
	return scalarOf[XMLElement](m)
}

func isBuiltinType(v interface{}) bool {
	if v == nil {
		return true
	}

	switch v.(type) {

	// builtin types
	case
		bool,
		int8,
		int16,
		int32,
		int64,
		uint8,
		uint16,
		uint32,
		uint64,
		float32,
		float64,
		string,
		[]byte,
		*DataValue,
		*DiagnosticInfo,
		*ExpandedNodeID,
		*ExtensionObject,
		*GUID,
		*LocalizedText,
		*NodeID,
		*QualifiedName,
		*Variant,
		StatusCode,
		time.Time,
		XMLElement:
		return true

	// slice or array of a builtin type
	default:
		v := reflect.ValueOf(v)
		switch v.Type().Kind() {
		case reflect.Array, reflect.Slice:
			innerType := v.Type().Elem()
			zeroValue := reflect.New(innerType).Elem().Interface()
			return isBuiltinType(zeroValue)

		default:
			return false
		}
	}
}

var variantTypeToTypeID = map[reflect.Type]TypeID{}
var variantTypeIDToType = map[TypeID]reflect.Type{
	TypeIDNull:            reflect.TypeOf(nil),
	TypeIDBoolean:         reflect.TypeOf(false),
	TypeIDSByte:           reflect.TypeOf(int8(0)),
	TypeIDByte:            reflect.TypeOf(uint8(0)),
	TypeIDInt16:           reflect.TypeOf(int16(0)),
	TypeIDUint16:          reflect.TypeOf(uint16(0)),
	TypeIDInt32:           reflect.TypeOf(int32(0)),
	TypeIDUint32:          reflect.TypeOf(uint32(0)),
	TypeIDInt64:           reflect.TypeOf(int64(0)),
	TypeIDUint64:          reflect.TypeOf(uint64(0)),
	TypeIDFloat:           reflect.TypeOf(float32(0)),
	TypeIDDouble:          reflect.TypeOf(float64(0)),
	TypeIDString:          reflect.TypeOf(string("")),
	TypeIDDateTime:        reflect.TypeOf(time.Time{}),
	TypeIDGUID:            reflect.TypeOf(new(GUID)),
	TypeIDByteString:      reflect.TypeOf([]byte{}),
	TypeIDXMLElement:      reflect.TypeOf(XMLElement("")),
	TypeIDNodeID:          reflect.TypeOf(new(NodeID)),
	TypeIDExpandedNodeID:  reflect.TypeOf(new(ExpandedNodeID)),
	TypeIDStatusCode:      reflect.TypeOf(StatusCode(0)),
	TypeIDQualifiedName:   reflect.TypeOf(new(QualifiedName)),
	TypeIDLocalizedText:   reflect.TypeOf(new(LocalizedText)),
	TypeIDExtensionObject: reflect.TypeOf(new(ExtensionObject)),
	TypeIDDataValue:       reflect.TypeOf(new(DataValue)),
	TypeIDVariant:         reflect.TypeOf(new(Variant)),
	TypeIDDiagnosticInfo:  reflect.TypeOf(new(DiagnosticInfo)),
}

func init() {
	for id, t := range variantTypeIDToType {
		variantTypeToTypeID[t] = id
	}
}
