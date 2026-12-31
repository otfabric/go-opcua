// SPDX-License-Identifier: MIT

package pubsub

import (
	"reflect"
	"time"
)

// maxHeldDepth is how deep heldBytes follows a value; the decoders refuse
// values nested as deep.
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
	s := sizer{visits: maxPlainVisits}
	n := s.referred(rv, 0)
	if s.visits < 0 {
		s = sizer{seen: map[part]struct{}{}}
		n = s.referred(rv, 0)
	}
	return int(rv.Type().Size()) + n
}

// maxPlainVisits is how many pointers, slices and maps of a value are followed
// without a look at whether they were counted already. Parts of a value of the
// application can refer to each other, with more paths through them than can
// be followed.
const maxPlainVisits = 1 << 16

// sizer adds up what a value refers to: each reference, up to visits of them,
// or each part once if seen is not nil.
type sizer struct {
	visits int
	seen   map[part]struct{}
}

// part is what a pointer, slice or map refers to.
type part struct {
	typ reflect.Type
	ptr uintptr
	len int
}

// enter reports whether what rv refers to is still to be counted.
func (s *sizer) enter(rv reflect.Value) bool {
	if s.seen == nil {
		s.visits--
		return s.visits >= 0
	}
	p := part{typ: rv.Type(), ptr: rv.Pointer()}
	if rv.Kind() == reflect.Slice {
		p.len = rv.Len()
	}
	if _, ok := s.seen[p]; ok {
		return false
	}
	s.seen[p] = struct{}{}
	return true
}

var timeType = reflect.TypeFor[time.Time]()

// referred returns the memory that rv refers to, without that of rv itself.
func (s *sizer) referred(rv reflect.Value, depth int) int {
	if depth > maxHeldDepth {
		return 0
	}
	n := 0
	switch rv.Kind() {
	case reflect.String:
		return rv.Len()
	case reflect.Interface:
		if e := rv.Elem(); e.IsValid() {
			return int(e.Type().Size()) + s.referred(e, depth+1)
		}
	case reflect.Pointer:
		if !rv.IsNil() && s.enter(rv) {
			return int(rv.Type().Elem().Size()) + s.referred(rv.Elem(), depth+1)
		}
	case reflect.Slice, reflect.Array:
		t := rv.Type().Elem()
		plain := t.Kind() <= reflect.Complex128 // refers to nothing
		if rv.Kind() == reflect.Slice {
			if rv.Len() == 0 || !plain && !s.enter(rv) {
				return 0
			}
			n = rv.Len() * int(t.Size())
		}
		if plain {
			return n
		}
		for i := range rv.Len() {
			n += s.referred(rv.Index(i), depth+1)
		}
	case reflect.Struct:
		if rv.Type() == timeType {
			return 0 // its Location is shared
		}
		for i := range rv.NumField() {
			n += s.referred(rv.Field(i), depth+1)
		}
	case reflect.Map:
		if rv.Len() == 0 || !s.enter(rv) {
			return 0
		}
		for it := rv.MapRange(); it.Next(); {
			k, e := it.Key(), it.Value()
			n += int(k.Type().Size()+e.Type().Size()) + s.referred(k, depth+1) + s.referred(e, depth+1)
		}
	default: // refers to nothing, or to what is no value (a func, a channel)
	}
	return n
}
