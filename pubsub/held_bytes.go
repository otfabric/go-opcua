// SPDX-License-Identifier: MIT

package pubsub

import (
	"reflect"
	"time"
)

// maxHeldDepth ends heldBytes for a value of the application that refers to
// itself; the decoders refuse values nested as deep.
const maxHeldDepth = 1024

// dataSetSize estimates the memory of a received DataSet, and of the values
// of its fields alone.
func dataSetSize(ds *ReceivedDataSet) (size, values int) {
	size = 256 + 8*len(ds.Changed)
	for _, f := range ds.Fields {
		size += 64 + len(f.Name)
		if f.Value != nil && f.Value.Value != nil {
			values += heldBytes(f.Value.Value.Value())
		}
	}
	return size + values, values
}

// heldBytes returns the memory the value v of a Variant holds: its own size,
// and that of all it refers to, whatever its type (the text of a
// LocalizedText, the body of an ExtensionObject, the elements of an array of
// arrays).
func heldBytes(v any) int {
	switch x := v.(type) {
	case nil:
		return 0
	case bool, int8, uint8, int16, uint16, int32, uint32, float32, int64, uint64, float64, time.Time:
		return 16
	case string:
		return 16 + len(x)
	case []byte:
		return 24 + len(x)
	}
	rv := reflect.ValueOf(v)
	return int(rv.Type().Size()) + referred(rv, 0)
}

var timeType = reflect.TypeFor[time.Time]()

// referred returns the memory that rv refers to, without that of rv itself.
func referred(rv reflect.Value, depth int) int {
	if depth > maxHeldDepth {
		return 0
	}
	n := 0
	switch rv.Kind() {
	case reflect.String:
		return rv.Len()
	case reflect.Pointer, reflect.Interface:
		if e := rv.Elem(); e.IsValid() {
			return int(e.Type().Size()) + referred(e, depth+1)
		}
	case reflect.Slice, reflect.Array:
		t := rv.Type().Elem()
		if rv.Kind() == reflect.Slice {
			n = rv.Len() * int(t.Size())
		}
		if t.Kind() <= reflect.Complex128 { // refers to nothing
			return n
		}
		for i := range rv.Len() {
			n += referred(rv.Index(i), depth+1)
		}
	case reflect.Struct:
		if rv.Type() == timeType {
			return 0 // its Location is shared
		}
		for i := range rv.NumField() {
			n += referred(rv.Field(i), depth+1)
		}
	case reflect.Map:
		for it := rv.MapRange(); it.Next(); {
			k, e := it.Key(), it.Value()
			n += int(k.Type().Size()+e.Type().Size()) + referred(k, depth+1) + referred(e, depth+1)
		}
	default: // refers to nothing, or to what is no value (a func, a channel)
	}
	return n
}
