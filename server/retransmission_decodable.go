// SPDX-License-Identifier: MIT

package server

import (
	"reflect"
	"slices"
	"sync"
	"time"

	"github.com/otfabric/go-opcua/ua"
)

// A message is kept in its UA Binary encoding only when the decoder of package
// ua takes the encoding back to values that encode as the message did. The
// encoder does not enforce the limits that the decoder sets on its input; they
// are checked here, by a walk of the values, before the message is compacted:
//
//   - an array of a Variant has at most ua.MaxVariantArrayLength elements
//     (ua/variant.go);
//   - a Variant has at most maxVariantDimensions ArrayDimensions, none of them
//     below 1 (ua/variant.go: the encoder writes [2 0] for two empty rows);
//   - the decoder counts the memory of what it decodes and allows budgetUnit
//     bytes of it for each byte of its input and decodeAllowance bytes more
//     (decodeBudget of ua/binary_budget.go). decodeCheck sums a bound of that
//     memory above what the decoder counts;
//   - an array of a structure without fields is no longer than
//     ua.MaxVariantArrayLength when the input is shorter (ua/decode.go).
//
// The walk also keeps decoded what would not encode as before after a
// decode: a ByteString of length zero (decoded as the null ByteString), a nil
// element or value that the decoder makes a zero value, an ExtensionObject
// whose body the decoder does not decode by a type of package ua or decodes
// by another one, and a scalar Variant that holds a Variant.
const (
	maxVariantDimensions = 32 // maxVariantArrayDimensions of ua/variant.go
	budgetUnit           = 16 // budgetUnit of ua/binary_budget.go
	// decodeAllowance is maxDynamicFields (ua/dynamic.go) units of
	// budgetUnit bytes.
	decodeAllowance = budgetUnit << 20
	// maxWalkDepth bounds the walk of the values of a structure.
	maxWalkDepth = 64
)

var (
	variantMemory         = int(reflect.TypeFor[ua.Variant]().Size())
	dataValueMemory       = int(reflect.TypeFor[ua.DataValue]().Size())
	diagnosticInfoMemory  = int(reflect.TypeFor[ua.DiagnosticInfo]().Size())
	extensionObjectMemory = int(reflect.TypeFor[ua.ExtensionObject]().Size() +
		reflect.TypeFor[ua.ExpandedNodeID]().Size() + reflect.TypeFor[ua.NodeID]().Size())
	// splitMemory is what the decoder counts for a slice of a matrix.
	splitMemory   = 2 * int(reflect.TypeFor[[]any]().Size())
	binaryEncoder = reflect.TypeFor[ua.BinaryEncoder]()
	upperSizes    sync.Map // reflect.Type -> int
	// unregisteredID is the TypeId of a structure that is not registered.
	unregisteredID = ua.NewTwoByteNodeID(0)
	// selfCounted are the values that the walk counts for themselves.
	selfCounted = map[reflect.Type]bool{
		reflect.TypeFor[*ua.Variant]():         true,
		reflect.TypeFor[*ua.DataValue]():       true,
		reflect.TypeFor[*ua.DiagnosticInfo]():  true,
		reflect.TypeFor[*ua.ExtensionObject](): true,
	}
)

// decodeCheck sums a bound of the memory that the decoder counts for the
// values it has walked.
type decodeCheck struct {
	mem int
}

// fits reports whether the memory fits in the budget of n bytes of input.
func (c *decodeCheck) fits(n int) bool {
	return c.mem <= decodeAllowance+budgetUnit*n
}

// take counts n values of size bytes; the decoder rounds up to budgetUnit.
func (c *decodeCheck) take(n, size int) {
	c.mem += n*size + budgetUnit
}

func (c *decodeCheck) dataChanges(v *ua.DataChangeNotification) bool {
	c.take(len(v.MonitoredItems), upperSize(reflect.TypeFor[*ua.MonitoredItemNotification]()))
	for _, n := range v.MonitoredItems {
		if n == nil || !c.dataValue(n.Value) {
			return false
		}
	}
	c.take(len(v.DiagnosticInfos), upperSize(reflect.TypeFor[*ua.DiagnosticInfo]()))
	for _, d := range v.DiagnosticInfos {
		if !c.diagnostic(d) {
			return false
		}
	}
	return true
}

func (c *decodeCheck) events(v *ua.EventNotificationList) bool {
	c.take(len(v.Events), upperSize(reflect.TypeFor[*ua.EventFieldList]()))
	for _, e := range v.Events {
		if e == nil {
			return false
		}
		c.take(len(e.EventFields), upperSize(reflect.TypeFor[*ua.Variant]()))
		for _, f := range e.EventFields {
			if !c.variant(f) {
				return false
			}
		}
	}
	return true
}

func (c *decodeCheck) dataValue(d *ua.DataValue) bool {
	if d == nil {
		return false
	}
	c.take(1, dataValueMemory+variantMemory)
	return !d.Has(ua.DataValueValue) || c.variant(d.Value)
}

func (c *decodeCheck) diagnostic(d *ua.DiagnosticInfo) bool {
	for {
		if d == nil {
			return false
		}
		c.take(1, diagnosticInfoMemory)
		if d.EncodingMask&ua.DiagnosticInfoInnerDiagnosticInfo == 0 {
			return true
		}
		d = d.InnerDiagnosticInfo
	}
}

func (c *decodeCheck) variant(v *ua.Variant) bool {
	if v == nil {
		return false
	}
	c.take(1, variantMemory)
	if !v.IsArray() {
		if _, ok := v.Value().(*ua.Variant); ok {
			return false
		}
		return c.value(reflect.ValueOf(v.Value()), 0)
	}
	n := int(v.ArrayLength())
	if n > ua.MaxVariantArrayLength {
		return false
	}
	if v.Has(ua.VariantArrayDimensions) {
		dims := v.ArrayDimensions()
		if len(dims) > maxVariantDimensions || slices.ContainsFunc(dims, func(d int32) bool { return d < 1 }) {
			return false
		}
		c.take(len(dims)*n, splitMemory)
	}
	return c.elements(reflect.ValueOf(v.Value()), 0)
}

// elements walks the elements of a Variant array, rows of a matrix included.
func (c *decodeCheck) elements(rv reflect.Value, depth int) bool {
	if rv.Kind() == reflect.Slice && rv.Type() != reflect.TypeFor[[]byte]() {
		if plain(rv.Type().Elem()) {
			c.take(rv.Len(), upperSize(rv.Type().Elem()))
			return true
		}
		for i := range rv.Len() {
			if !c.elements(rv.Index(i), depth+1) {
				return false
			}
		}
		return true
	}
	c.take(1, upperSize(rv.Type()))
	return c.value(rv, depth)
}

func (c *decodeCheck) extensionObject(e *ua.ExtensionObject, depth int) bool {
	if e == nil {
		return false
	}
	c.take(1, extensionObjectMemory)
	switch v := e.Value.(type) {
	case nil:
		// A binary body the decoder may decode by a type of package ua.
		return e.EncodingMask != ua.ExtensionObjectBinary || e.RawBody == nil
	case ua.XMLElement, *ua.XMLElement:
		return true
	case []byte, *ua.DynamicStructure:
		return false
	default:
		id := ua.ExtensionObjectTypeID(v)
		if e.TypeID == nil || e.TypeID.NodeID == nil || e.TypeID.NamespaceURI != "" || e.TypeID.ServerIndex != 0 ||
			id == nil || !e.TypeID.NodeID.Equal(id.NodeID) || id.NodeID.Equal(unregisteredID) {
			// Not decoded by the type it is, or not a registered type.
			return false
		}
		rv := reflect.ValueOf(v)
		c.take(1, upperSize(rv.Type()))
		return c.value(rv, depth+1)
	}
}

// value walks a value that the decoder makes again: the builtin types of a
// Variant and the fields of a structure of package ua or one registered with
// it.
func (c *decodeCheck) value(rv reflect.Value, depth int) bool {
	if depth > maxWalkDepth {
		return false
	}
	switch {
	case !rv.IsValid():
		return true // the null Variant
	case !rv.CanInterface():
		return false // a field the walk cannot see
	}
	switch x := rv.Interface().(type) {
	case *ua.Variant:
		return c.variant(x)
	case *ua.DataValue:
		return c.dataValue(x)
	case *ua.DiagnosticInfo:
		return c.diagnostic(x)
	case *ua.ExtensionObject:
		return c.extensionObject(x, depth)
	case []byte:
		return x == nil || len(x) > 0
	case time.Time:
		return true
	}
	if rv.Type().Implements(binaryEncoder) || reflect.PointerTo(rv.Type()).Implements(binaryEncoder) {
		// NodeId, QualifiedName, LocalizedText and the like.
		return rv.Kind() != reflect.Pointer || !rv.IsNil()
	}
	switch rv.Kind() {
	case reflect.Pointer:
		return !rv.IsNil() && c.value(rv.Elem(), depth+1)
	case reflect.Struct:
		for i := range rv.NumField() {
			if !c.value(rv.Field(i), depth+1) {
				return false
			}
		}
		return true
	case reflect.Slice, reflect.Array:
		t := rv.Type().Elem()
		if rv.Len() > ua.MaxVariantArrayLength && emptyEncoding(t, 0) {
			return false
		}
		c.take(rv.Len(), upperSize(t))
		if plain(t) {
			return true
		}
		for i := range rv.Len() {
			if !c.value(rv.Index(i), depth+1) {
				return false
			}
		}
		return true
	default:
		// Numbers, Booleans and strings; nothing else is a value of
		// a structure that the decoder makes.
		return plain(rv.Type())
	}
}

// plain reports whether a value of type t is a number, a Boolean or a string,
// which the walk need not look at.
func plain(t reflect.Type) bool {
	return t.Kind() >= reflect.Bool && t.Kind() <= reflect.Float64 || t.Kind() == reflect.String
}

// emptyEncoding reports whether a value of type t has no UA Binary encoding:
// a structure without fields, or with nothing but such structures in it.
func emptyEncoding(t reflect.Type, depth int) bool {
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct || depth > maxWalkDepth || t == reflect.TypeFor[time.Time]() {
		return false
	}
	for i := range t.NumField() {
		if !emptyEncoding(t.Field(i).Type, depth+1) {
			return false
		}
	}
	return true
}

// upperSize returns a bound of the memory that the decoder counts for a value
// of type t when it makes an element of an array: the value, and what its
// pointers point to, but for the Variant, DataValue, DiagnosticInfo and
// ExtensionObject values, which the walk counts where it meets them, as the
// decoder does.
func upperSize(t reflect.Type) int {
	if n, ok := upperSizes.Load(t); ok {
		return n.(int)
	}
	n := walkUpperSize(t, map[reflect.Type]bool{})
	upperSizes.Store(t, n)
	return n
}

func walkUpperSize(t reflect.Type, visiting map[reflect.Type]bool) int {
	n := int(t.Size())
	if t.Kind() == reflect.Pointer {
		if selfCounted[t] {
			return n
		}
		t = t.Elem()
		n += int(t.Size())
	}
	if visiting[t] || t.Kind() != reflect.Struct {
		return n
	}
	visiting[t] = true
	defer delete(visiting, t)
	for i := range t.NumField() {
		f := t.Field(i).Type
		n += walkUpperSize(f, visiting) - int(f.Size())
	}
	return n
}
