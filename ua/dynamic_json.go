// SPDX-License-Identifier: MIT

package ua

import (
	"fmt"
	"math/big"
	"reflect"
	"slices"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/appcall"
)

// This file decodes, from the JSON DataEncoding (OPC 10000-6 §5.4.6 to §5.4.8),
// the Structures and Unions a program has no Go type for, as dynamic.go does from
// the UA Binary one.

// WithDynamicTypes makes [DecodeJSON] decode the JSON body of an ExtensionObject of
// a DataType without a Go type (OPC 10000-6 §5.4.2.16), an error otherwise, with
// the set types returns for that DataType. The Value is a [*DynamicStructure] and
// the TypeId that of the Default Binary encoding. A DataType the set does not have
// as a Structure with a DefaultEncodingId, or for which types returns nil, stays an
// error. A binary body in the JSON (UaEncoding 1) whose UaTypeId is such a DataType
// gets the TypeId of its Default Binary encoding; it is not decoded. A Go type that
// is registered with that encoding comes first.
//
// A field that the Compact form leaves out has its default value, but for a
// mandatory array, which is nil.
func WithDynamicTypes(types func(dataTypeID *NodeID) *DynamicTypes) CodecOption {
	if types != nil && !appcall.Library(types) {
		app := types
		// Run with a deadline: the decoders run under the locks of their
		// callers. One that fails knows no type.
		types = func(dataTypeID *NodeID) *DynamicTypes {
			s, _ := appcall.Call(func() (*DynamicTypes, error) { return app(dataTypeID), nil })
			return s
		}
	}
	return func(o *codecOptions) { o.dynamic = types }
}

// maxDynamicJSONFields bounds the fields of the dynamic Structures of a document:
// the Compact form leaves out those with a default value, so that the document does
// not bound them.
const maxDynamicJSONFields = 1 << 22

// dynamicType returns the Structure dataTypeID and its set, nil without one.
func (d *jsonDecoder) dynamicType(dataTypeID *NodeID) (*DynamicTypes, *DynamicType) {
	if d.o.dynamic == nil {
		return nil, nil
	}
	s := d.o.dynamic(dataTypeID)
	if s == nil {
		return nil, nil
	}
	t := s.structureType(dataTypeID)
	if t == nil {
		// A peer that writes the encoding, which is never a DataType too.
		t = s.TypeByEncoding(dataTypeID)
	}
	return s, t
}

// dynamicStructure decodes the members of n into a value of the Structure t.
func (d *jsonDecoder) dynamicStructure(s *DynamicTypes, t *DynamicType, n *jsonNode) (*DynamicStructure, error) {
	if n.kind != jsonObject {
		return nil, d.mismatch(n, t.DataTypeID.String())
	}
	v, err := d.newDynamic(s, t)
	if err != nil {
		return nil, err
	}
	sd := t.structure()
	members := make(map[string]*jsonNode, len(n.keys))
	for i, k := range n.keys {
		members[k] = &n.arr[i]
	}
	if isUnion(sd) {
		return v, d.dynamicUnion(v, members)
	}
	optional := sd.StructureType == StructureTypeStructureWithOptionalFields
	var mask uint32
	m := members[encodingMaskName]
	masked := optional && !m.isNull()
	if masked {
		if err := d.setInt(m, reflect.ValueOf(&mask).Elem()); err != nil {
			return nil, fmt.Errorf("%s.%s: %w", t.Name, encodingMaskName, err)
		}
	}
	bit := uint(0)
	for i, f := range sd.Fields {
		m, ok := members[f.Name]
		if optional && f.IsOptional {
			present := ok
			if masked {
				present = mask&(1<<bit) != 0
			}
			bit++
			if !present {
				if !m.isNull() {
					return nil, d.errorf("%s.%s is not in the EncodingMask", t.Name, f.Name)
				}
				continue
			}
		}
		if v.Fields[i], err = d.dynamicField(s, sd, f, m); err != nil {
			return nil, fmt.Errorf("%s.%s: %w", t.Name, f.Name, err)
		}
	}
	if uint64(mask)>>bit != 0 {
		// §5.2.7, to which Table 46 refers
		return nil, d.errorf("the EncodingMask %d of %s has unassigned bits", mask, t.Name)
	}
	return v, nil
}

// newDynamic returns a value of t without fields.
func (d *jsonDecoder) newDynamic(s *DynamicTypes, t *DynamicType) (*DynamicStructure, error) {
	n := len(t.structure().Fields)
	if d.dynamicFields += n; d.dynamicFields > maxDynamicJSONFields {
		return nil, codecError(StatusBadEncodingLimitsExceeded, "json", "", "more than %d fields of dynamic Structures", maxDynamicJSONFields)
	}
	return &DynamicStructure{Type: t, Fields: make([]any, n), types: s}, nil
}

// dynamicUnion decodes the members of a Union into v. The SwitchField, "only present
// in the CompactEncoding", and the field have to agree (OPC 10000-6 §5.4.8).
func (d *jsonDecoder) dynamicUnion(v *DynamicStructure, members map[string]*jsonNode) error {
	sd, name := v.Type.structure(), v.Type.Name
	m := members[switchFieldName]
	if !m.isNull() {
		if err := d.setInt(m, reflect.ValueOf(&v.Switch).Elem()); err != nil {
			return fmt.Errorf("%s.%s: %w", name, switchFieldName, err)
		}
		if uint64(v.Switch) > uint64(len(sd.Fields)) {
			return d.errorf("the SwitchField %d of %s has no field", v.Switch, name)
		}
	}
	for i, f := range sd.Fields {
		if _, ok := members[f.Name]; !ok {
			continue
		}
		sw := uint32(i + 1) // i < len(Fields), a slice length
		if v.Switch != sw && (v.Switch != 0 || !m.isNull()) {
			return d.errorf("%s is not the only field of the union %s", f.Name, name)
		}
		v.Switch = sw
	}
	if v.Switch == 0 {
		return nil
	}
	f := sd.Fields[v.Switch-1]
	x, err := d.dynamicField(v.types, sd, f, members[f.Name])
	if err != nil {
		return fmt.Errorf("%s.%s: %w", name, f.Name, err)
	}
	v.Fields[v.Switch-1] = x
	return nil
}

// dynamicField decodes the value of the field f of sd, the default value for null
// or without one. A null array is nil, but for an optional field, of which nil is
// the absence.
func (d *jsonDecoder) dynamicField(s *DynamicTypes, sd *StructureDefinition, f *StructureField, n *jsonNode) (any, error) {
	c, err := s.codecOf(f.DataType, subtyped(sd) && f.IsOptional)
	if err != nil {
		return nil, err
	}
	value := func(n *jsonNode) (any, error) { return d.dynamicValue(s, c, f.DataType, n) }
	if f.ValueRank == valueRankScalar {
		return value(n)
	}
	if n.isNull() {
		switch {
		case !f.IsOptional || sd.StructureType != StructureTypeStructureWithOptionalFields:
			return nil, nil
		case f.ValueRank > 1:
			return &DynamicMatrix{Dimensions: make([]int32, f.ValueRank)}, nil
		}
		n = &jsonNode{kind: jsonArray}
	}
	if f.ValueRank == 1 {
		return d.dynamicValues(c, n, value)
	}
	// "Multidimensional Arrays are encoded as JSON object" (§5.4.5 Table 44).
	if n.kind != jsonObject {
		return nil, d.mismatch(n, "Matrix")
	}
	dims, err := d.dims(n.get("Dimensions"))
	if err != nil {
		return nil, err
	}
	if len(dims) != int(f.ValueRank) {
		return nil, d.errorf("%d dimensions for ValueRank %d", len(dims), f.ValueRank)
	}
	a := n.get("Array")
	if a.isNull() {
		a = &jsonNode{kind: jsonArray}
	}
	total := int64(1)
	for _, dim := range dims {
		// The product of the dimensions so far is at most the elements.
		if total *= int64(max(dim, 0)); total > int64(len(a.arr)) {
			break
		}
	}
	if slices.ContainsFunc(dims, func(dim int32) bool { return dim <= 0 }) {
		total = 0 // "If any dimension has a length <= 0, then no values are encoded" (§5.2.5)
	}
	if total != int64(len(a.arr)) {
		return nil, d.errorf("%d values for a matrix of %v", len(a.arr), dims)
	}
	v, err := d.dynamicValues(c, a, value)
	if err != nil {
		return nil, err
	}
	return &DynamicMatrix{Dimensions: dims, Values: v}, nil
}

// dynamicValues decodes the elements of a JSON array into a slice.
func (d *jsonDecoder) dynamicValues(c fieldCodec, n *jsonNode, value func(*jsonNode) (any, error)) (any, error) {
	if n.kind != jsonArray {
		return nil, d.mismatch(n, "array")
	}
	out := reflect.MakeSlice(reflect.SliceOf(c.valueType()), len(n.arr), len(n.arr))
	for i := range n.arr {
		v, err := value(&n.arr[i])
		if err != nil {
			return nil, err
		}
		out.Index(i).Set(reflect.ValueOf(v))
	}
	return out.Interface(), nil
}

// dynamicValue decodes a value of the codec, the default value for null.
func (d *jsonDecoder) dynamicValue(s *DynamicTypes, c fieldCodec, dataType *NodeID, n *jsonNode) (any, error) {
	if c.kind == codecDynamic {
		if n.isNull() {
			return d.newDynamic(s, c.dyn)
		}
		return d.dynamicStructure(s, c.dyn, n)
	}
	t := c.valueType()
	v := reflect.New(t).Elem()
	switch {
	case n.isNull() && c.kind == codecBuiltIn:
		v.Set(zeroBuiltin(t))
	case n.isNull():
		v.Set(reflect.New(t.Elem()))
		fillRequired(v.Elem())
	case dataType.Equal(NewNumericNodeID(0, id.Decimal)):
		if n.kind == jsonObject && (len(n.keys) == 0 || n.get("UaTypeId") != nil) {
			return d.extensionObject(n)
		}
		return d.decimal(n)
	case n.kind == jsonString && s.isEnum(dataType):
		// The Verbose form of an Enumeration, "<name>_<value>" (§5.4.4.2).
		i, ok := parseEnum(n.s, nil)
		if !ok || i != int64(int32(i)) {
			return nil, d.errorf("%q is not a value of %s", n.s, dataType)
		}
		return int32(i), nil
	default:
		if err := d.value(n, v); err != nil {
			return nil, err
		}
	}
	return v.Interface(), nil
}

// isEnum reports whether dataType is an Enumeration, which is encoded as an Int32.
func (s *DynamicTypes) isEnum(dataType *NodeID) bool {
	t := s.Type(dataType)
	if t == nil || t.BuiltIn != TypeIDInt32 {
		return false
	}
	_, ok := t.Definition.(*EnumDefinition)
	return ok
}

// maxDecimalDigits bounds the text of the Value of a Decimal.
const maxDecimalDigits = 1024

// decimal decodes a Decimal, "a JSON object with the fields in Table 43" (OPC
// 10000-6 §5.4.3), into the ExtensionObject it is in UA Binary: the Scale, an Int16,
// and the Value, a little-endian signed integer (§5.1.10).
func (d *jsonDecoder) decimal(n *jsonNode) (*ExtensionObject, error) {
	if n.kind != jsonObject {
		return nil, d.mismatch(n, "Decimal")
	}
	var scale int16
	if m := n.get("Scale"); !m.isNull() {
		if err := d.setInt(m, reflect.ValueOf(&scale).Elem()); err != nil {
			return nil, err
		}
	}
	value := new(big.Int)
	if m := n.get("Value"); !m.isNull() {
		s, err := d.intText(m, "Decimal")
		if err != nil {
			return nil, err
		}
		if len(s) > maxDecimalDigits {
			return nil, d.errorf("a Decimal of %d digits", len(s))
		}
		if _, ok := value.SetString(s, 10); !ok {
			return nil, d.errorf("%q is not the Value of a Decimal", s)
		}
	}
	// Two's complement in the fewest bytes that keep the sign.
	size := uint(value.BitLen()/8 + 1)
	if value.Sign() < 0 {
		value.Add(value, new(big.Int).Lsh(big.NewInt(1), 8*size))
	}
	b := value.FillBytes(make([]byte, size))
	slices.Reverse(b)
	body := append([]byte{byte(scale), byte(uint16(scale) >> 8)}, b...)
	return &ExtensionObject{EncodingMask: ExtensionObjectBinary, TypeID: NewTwoByteExpandedNodeID(id.Decimal), Value: body}, nil
}
