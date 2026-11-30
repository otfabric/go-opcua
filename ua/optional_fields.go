// SPDX-License-Identifier: MIT

package ua

import (
	"reflect"
	"strings"
)

// Structures with optional fields and unions in the JSON and XML encodings
// (OPC 10000-6 §5.3.6, §5.3.7, §5.4.7, §5.4.8). Optional fields are marked with
// the option "optional" of the struct tag, unions with DataTypeInfo.Union.

const (
	encodingMaskName = "EncodingMask"
	switchFieldName  = "SwitchField"

	optionalTag = ",optional"
)

// parseFieldTag returns the name a struct tag gives a field, empty if none,
// and whether the field is optional.
func parseFieldTag(tag string) (name string, optional bool) {
	return strings.CutSuffix(tag, optionalTag)
}

// tooManyOptional reports whether the EncodingMask has no bit for every
// optional field.
func (si *structInfo) tooManyOptional() bool { return len(si.optional) > maxOptionalFields }

// isPresent reports whether an optional field or a field of a union is
// present. A value of a type that has no nil is present if it is not zero.
func isPresent(f reflect.Value) bool {
	switch f.Kind() {
	case reflect.Pointer, reflect.Slice, reflect.Interface:
		return !f.IsNil()
	default:
		return !f.IsZero()
	}
}

// encodingMask returns the EncodingMask of v: a bit per optional field, in the
// order of the fields.
func (si *structInfo) encodingMask(v reflect.Value) uint32 {
	var mask uint32
	for i, bit := range si.optional {
		if isPresent(v.Field(i)) {
			mask |= 1 << bit
		}
	}
	return mask
}

// unionField returns the index of the field of the union v, -1 if it is NULL.
// ok is false if more than one field is present.
func (si *structInfo) unionField(v reflect.Value) (idx int, ok bool) {
	idx = -1
	for i := range si.fields {
		if !isPresent(v.Field(i)) {
			continue
		}
		if idx >= 0 {
			return -1, false
		}
		idx = i
	}
	return idx, true
}

// isDefault reports whether the structure v is the default value of its type.
// "A Union with any field present is not NULL even if the value of the field
// is" (§5.2.8), and neither is a structure with a present optional field.
func (si *structInfo) isDefault(v reflect.Value) bool {
	for i := range si.fields {
		f := v.Field(i)
		if _, optional := si.optional[i]; optional || si.union {
			if isPresent(f) {
				return false
			}
		} else if !si.isDefaultField(i, f) {
			return false
		}
	}
	return true
}

// isDefaultPresent reports whether a present field holds the default value of
// its DataType.
func isDefaultPresent(f reflect.Value) bool {
	if f.Kind() == reflect.Pointer && kindOf(f.Type()) == kindInvalid {
		f = f.Elem()
	}
	return isDefaultValue(f)
}

// clearOptional makes the optional fields, or all fields of a union, absent
// before a document is decoded into the structure.
func (si *structInfo) clearOptional(v reflect.Value) {
	if si.union {
		v.SetZero()
		return
	}
	for i := range si.optional {
		v.Field(i).SetZero()
	}
}

// ensurePresent gives a present field, for which the document has no value or
// NULL, the default value of its type in a form that is not absent. It returns
// false for a type the codecs do not decode.
func ensurePresent(f reflect.Value) bool {
	if isPresent(f) {
		return true
	}
	if kindOf(f.Type()) == kindInvalid && !decodablePointer(f.Type()) {
		return false
	}
	switch f.Kind() {
	case reflect.Slice:
		f.Set(reflect.MakeSlice(f.Type(), 0, 0))
	case reflect.Pointer:
		z := zeroElement(f.Type())
		if z.IsNil() {
			z = reflect.New(f.Type().Elem())
		}
		f.Set(z)
	default: // the zero value is all there is
	}
	return true
}

// decodablePointer reports whether t is a pointer to a value the codecs know, which
// is how an optional field of a built-in type, an Enumeration or a ByteString
// is held.
func decodablePointer(t reflect.Type) bool {
	return t.Kind() == reflect.Pointer && kindOf(t.Elem()) != kindInvalid
}
