// SPDX-License-Identifier: MIT

package pubsub

import (
	"reflect"
	"time"
)

// maxHeldDepth is how deep heldBytes follows a value without knowing which
// parts it has seen; the decoders refuse values nested as deep.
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
	s := sizer{budget: maxPlainParts}
	n := s.referred(rv, 0)
	if s.over {
		n = linkedBytes(rv)
	}
	return int(rv.Type().Size()) + n
}

// maxPlainParts is how many parts of a value heldBytes looks at without
// knowing which it has seen: more than a message can have. Parts of a value of
// the application can refer to each other, with more paths through them than
// can be followed.
const maxPlainParts = 1 << 24

// linkedBytes is what rv refers to, each part counted once, however deep.
func linkedBytes(rv reflect.Value) int {
	s := sizer{seen: map[part]struct{}{}}
	n := s.referred(rv, 0)
	for len(s.todo) > 0 {
		next := s.todo[len(s.todo)-1]
		s.todo = s.todo[:len(s.todo)-1]
		n += s.target(next, 0)
	}
	return n
}

// sizer adds up what a value refers to. Without seen it follows each reference
// as it comes, and is over once it went too deep or looked at more than budget
// parts. With seen it puts those it has not seen in todo.
type sizer struct {
	budget int
	over   bool
	seen   map[part]struct{}
	todo   []reflect.Value
}

// part is what a pointer, slice or map refers to.
type part struct {
	typ reflect.Type
	ptr uintptr
	len int
}

var timeType = reflect.TypeFor[time.Time]()

// referred returns the memory that rv refers to, without that of rv itself.
func (s *sizer) referred(rv reflect.Value, depth int) int {
	switch rv.Kind() {
	case reflect.String:
		return rv.Len()
	case reflect.Pointer, reflect.Interface:
		if !rv.IsNil() {
			return s.follow(rv, 1, depth)
		}
	case reflect.Slice, reflect.Map:
		if n := rv.Len(); n > 0 {
			return s.follow(rv, n, depth)
		}
	case reflect.Array:
		return s.elements(rv, depth)
	case reflect.Struct:
		if rv.Type() == timeType {
			return 0 // its Location is shared
		}
		n := 0
		for i := range rv.NumField() {
			n += s.referred(rv.Field(i), depth)
		}
		return n
	default: // refers to nothing, or to what is no value (a func, a channel)
	}
	return 0
}

// follow returns the memory of what rv refers to, which has parts parts, and of
// all that refers to; 0 for one that is counted already, or later.
func (s *sizer) follow(rv reflect.Value, parts, depth int) int {
	if s.seen == nil {
		if s.budget -= parts; s.budget < 0 || depth >= maxHeldDepth {
			s.over = true
			return 0
		}
		return s.target(rv, depth+1)
	}
	if rv.Kind() != reflect.Interface { // which has a value of its own
		p := part{typ: rv.Type(), ptr: rv.Pointer(), len: parts}
		if _, ok := s.seen[p]; ok {
			return 0
		}
		s.seen[p] = struct{}{}
	}
	s.todo = append(s.todo, rv)
	return 0
}

// target returns the memory of what rv refers to, and of all that refers to.
func (s *sizer) target(rv reflect.Value, depth int) int {
	switch rv.Kind() {
	case reflect.Slice:
		return rv.Len()*int(rv.Type().Elem().Size()) + s.elements(rv, depth)
	case reflect.Map:
		n := 0
		for it := rv.MapRange(); it.Next() && !s.over; {
			k, e := it.Key(), it.Value()
			n += int(k.Type().Size()+e.Type().Size()) + s.referred(k, depth) + s.referred(e, depth)
		}
		return n
	default:
		e := rv.Elem()
		return int(e.Type().Size()) + s.referred(e, depth)
	}
}

// elements returns the memory that the elements of a slice or array refer to.
func (s *sizer) elements(rv reflect.Value, depth int) int {
	if rv.Type().Elem().Kind() <= reflect.Complex128 { // they refer to nothing
		return 0
	}
	n := 0
	for i := 0; i < rv.Len() && !s.over; i++ {
		n += s.referred(rv.Index(i), depth)
	}
	return n
}
