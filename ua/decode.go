// SPDX-License-Identifier: MIT

package ua

import (
	"bytes"
	"fmt"
	"math"
	"reflect"
	"sync"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/internal/appcall"
)

var (
	binaryDecoder = reflect.TypeFor[BinaryDecoder]()
	timeType      = reflect.TypeFor[time.Time]()
)

type BinaryDecoder interface {
	Decode([]byte) (int, error)
}

// Decode reads v, a pointer, from b and returns the number of bytes that it took.
// What v held before is gone: a field that is not in the encoding, such as one
// that the encoding mask of a DataValue leaves out or a null array, has its zero
// value afterwards. When Decode fails, the content of v is unspecified.
func Decode(b []byte, v interface{}) (int, error) {
	return decode(b, reflect.ValueOf(v), traceDepth(0), nil)
}

// decode reads val from b. depth is the nesting depth of the enclosing
// value (see [MaxBinaryNestingDepth]), left the budget of the message (see
// decodeBudget), nil for one of its own.
func decode(b []byte, val reflect.Value, depth int, left *int) (n int, err error) {
	buf := Buffer{buf: b, depth: depth, left: left}
	decoderOf(val.Type())(&buf, val)
	if depth&traceCodec != 0 {
		callback.DefaultLogger().Debug("decoded", "type", val.Type(), "bytes", buf.pos, "error", buf.err)
	}
	return buf.pos, buf.err
}

// binaryReader is implemented by the types of this package that decode
// themselves; see binaryAppender.
type binaryReader interface {
	// readBinary reads the value from b into the zero value. When it fails, b
	// has the error and is after what was read.
	readBinary(b *Buffer)
	// reset sets the value to the zero value. readBinary leaves what is not in
	// the encoding as it is; a value that is allocated to be read needs no
	// reset, one of the caller does (readUsed).
	reset()
}

// readUsed reads x, a value of the caller, which may hold a previous value.
func readUsed(b *Buffer, x binaryReader) {
	if b.err == nil {
		x.reset()
		x.readBinary(b)
	}
}

// decodeFunc reads a value of one type from b. It sets the error of b when it
// fails; b is then after what was read of the value itself, without what was
// read of the field or the element that failed.
type decodeFunc func(b *Buffer, v reflect.Value)

var decoders sync.Map // reflect.Type -> decodeFunc

// decoderOf returns the decodeFunc of t.
func decoderOf(t reflect.Type) decodeFunc {
	if f, ok := decoders.Load(t); ok {
		return f.(decodeFunc)
	}
	made := map[reflect.Type]*decodeFunc{}
	f := makeDecoder(t, made)
	for t, f := range made {
		decoders.LoadOrStore(t, *f)
	}
	return f
}

// makeDecoder returns the decodeFunc of t; see makeEncoder.
func makeDecoder(t reflect.Type, made map[reflect.Type]*decodeFunc) decodeFunc {
	if f, ok := decoders.Load(t); ok {
		return f.(decodeFunc)
	}
	if f, ok := made[t]; ok {
		if *f != nil {
			return *f
		}
		return func(b *Buffer, v reflect.Value) { (*f)(b, v) }
	}
	f := new(decodeFunc)
	made[t] = f
	*f = newDecoder(t, made)
	return *f
}

func newDecoder(t reflect.Type, made map[reflect.Type]*decodeFunc) decodeFunc {
	switch {
	case t.Implements(binaryDecoder):
		if _, ok := newValues[t]; ok {
			return func(b *Buffer, v reflect.Value) { readUsed(b, v.Interface().(binaryReader)) }
		}
		return func(b *Buffer, v reflect.Value) { b.readDecoder(v.Interface()) }
	case t == timeType:
		return func(b *Buffer, v reflect.Value) { *v.Addr().Interface().(*time.Time) = b.ReadTime() }
	case t.ConvertibleTo(timeType):
		return func(b *Buffer, v reflect.Value) { v.Set(reflect.ValueOf(b.ReadTime()).Convert(t)) }
	}

	switch t.Kind() {
	case reflect.Bool:
		return func(b *Buffer, v reflect.Value) { v.SetBool(b.ReadBool()) }
	case reflect.Int8:
		return func(b *Buffer, v reflect.Value) { v.SetInt(int64(b.ReadInt8())) }
	case reflect.Uint8:
		return func(b *Buffer, v reflect.Value) { v.SetUint(uint64(b.ReadUint8())) }
	case reflect.Int16:
		return func(b *Buffer, v reflect.Value) { v.SetInt(int64(b.ReadInt16())) }
	case reflect.Uint16:
		return func(b *Buffer, v reflect.Value) { v.SetUint(uint64(b.ReadUint16())) }
	case reflect.Int32:
		return func(b *Buffer, v reflect.Value) { v.SetInt(int64(b.ReadInt32())) }
	case reflect.Uint32:
		return func(b *Buffer, v reflect.Value) { v.SetUint(uint64(b.ReadUint32())) }
	case reflect.Int64:
		return func(b *Buffer, v reflect.Value) { v.SetInt(b.ReadInt64()) }
	case reflect.Uint64:
		return func(b *Buffer, v reflect.Value) { v.SetUint(b.ReadUint64()) }
	case reflect.Float32:
		return func(b *Buffer, v reflect.Value) { v.SetFloat(float64(b.ReadFloat32())) }
	case reflect.Float64:
		return func(b *Buffer, v reflect.Value) { v.SetFloat(b.ReadFloat64()) }
	case reflect.String:
		return func(b *Buffer, v reflect.Value) { v.SetString(b.ReadString()) }
	case reflect.Slice:
		return newSliceDecoder(t, made)
	case reflect.Array:
		return newArrayDecoder(t, made)
	case reflect.Pointer:
		elem := makeDecoder(t.Elem(), made)
		return func(b *Buffer, v reflect.Value) { elem(b, v.Elem()) }
	case reflect.Struct:
		return newStructDecoder(t, made)
	default:
		return func(b *Buffer, _ reflect.Value) { b.err = fmt.Errorf("%w: %s", errors.ErrUnsupportedType, t) }
	}
}

// readDecoder reads x, a BinaryDecoder, with its Decode method.
func (b *Buffer) readDecoder(x any) {
	if b.err != nil {
		return
	}
	var n int
	if d, ok := x.(depthDecoder); ok {
		n, b.err = d.decodeDepth(b.buf[b.pos:], b.depth, b.budget())
	} else {
		n, b.err = appcall.Decode(x.(BinaryDecoder), b.buf[b.pos:])
	}
	b.pos += n
}

// newValues are the types that nearly all pointers of the structures have, with
// a function that sets a pointer to a new value and reads it.
var newValues map[reflect.Type]decodeFunc

func init() {
	newValues = map[reflect.Type]decodeFunc{
		reflect.TypeFor[*NodeID]():          readNew(func() *NodeID { return new(NodeID) }),
		reflect.TypeFor[*ExpandedNodeID]():  readNew(func() *ExpandedNodeID { return new(ExpandedNodeID) }),
		reflect.TypeFor[*QualifiedName]():   readNew(func() *QualifiedName { return new(QualifiedName) }),
		reflect.TypeFor[*LocalizedText]():   readNew(func() *LocalizedText { return new(LocalizedText) }),
		reflect.TypeFor[*GUID]():            readNew(func() *GUID { return new(GUID) }),
		reflect.TypeFor[*Variant]():         readNew(func() *Variant { return new(Variant) }),
		reflect.TypeFor[*DiagnosticInfo]():  readNew(func() *DiagnosticInfo { return new(DiagnosticInfo) }),
		reflect.TypeFor[*ExtensionObject](): readNew(func() *ExtensionObject { return new(ExtensionObject) }),
		reflect.TypeFor[*DataValue](): func(b *Buffer, v reflect.Value) {
			readNewDataValue(b, v.Addr().Interface().(**DataValue))
		},
	}
}

func readNew[T binaryReader](alloc func() T) decodeFunc {
	return func(b *Buffer, v reflect.Value) {
		x := alloc()
		*v.Addr().Interface().(*T) = x
		x.readBinary(b)
	}
}

// makeNewDecoder returns the function that reads a field or an element of the
// type t: "if it is a pointer we need to create the value before we can
// marshal data into it".
func makeNewDecoder(t reflect.Type, made map[reflect.Type]*decodeFunc) decodeFunc {
	if f, ok := newValues[t]; ok {
		return f
	}
	f := makeDecoder(t, made)
	if t.Kind() != reflect.Pointer {
		return f
	}
	elem := t.Elem()
	hot, isHot := hotStructs[t]
	return func(b *Buffer, v reflect.Value) {
		if isHot && b.depth&traceCodec == 0 {
			hot.decode(b, v)
			return
		}
		v.Set(reflect.New(elem))
		f(b, v)
	}
}

func newStructDecoder(t reflect.Type, made map[reflect.Type]*decodeFunc) decodeFunc {
	fields := make([]decodeFunc, t.NumField())
	for i := range fields {
		fields[i] = makeNewDecoder(t.Field(i).Type, made)
	}
	return func(b *Buffer, v reflect.Value) {
		for i, f := range fields {
			pos := b.pos
			f(b, v.Field(i))
			if b.depth&traceCodec != 0 {
				ft := t.Field(i)
				callback.DefaultLogger().Debug("decode", "name", t.String()+"."+ft.Name, "type", ft.Type, "bytes", b.pos-pos, "error", b.err)
			}
			if b.err != nil {
				b.pos = pos
				return
			}
		}
	}
}

func newSliceDecoder(t reflect.Type, made map[reflect.Type]*decodeFunc) decodeFunc {
	// elemType is the type of the slice elements
	// e.g. *Foo for []*Foo
	elemType := t.Elem()
	if elemType.Kind() == reflect.Uint8 {
		return func(b *Buffer, v reflect.Value) {
			n, ok := b.readArrayLength()
			if !ok {
				v.SetZero()
				return
			}
			// A copy, as ReadBytes makes.
			v.SetBytes(bytes.Clone(b.ReadN(n)))
		}
	}

	elem := makeNewDecoder(elemType, made)
	hot, isHot := hotSlices[t]
	empty := emptyStruct(elemType)
	size := decodedSize(elemType)
	if empty {
		size = emptyElementMemory
	}

	return func(b *Buffer, v reflect.Value) {
		n, ok := b.readArrayLength()
		if !ok {
			v.SetZero()
			return
		}
		// The length is the claim of the sender; the slice must not be
		// allocated on its word. Every element takes at least one byte of the
		// input - unless it is a structure without fields, of which a sane
		// number is accepted - so four bytes of input cannot ask for gigabytes.
		limit := b.Len()
		if empty {
			limit = max(limit, MaxVariantArrayLength)
		}
		if n > limit {
			b.err = fmt.Errorf("%w: %d elements, %d bytes of input", errors.ErrArrayTooLarge, n, b.Len())
			return
		}
		if b.err = takeMemory(b.budget(), n, size); b.err != nil {
			return
		}
		if isHot && b.depth&traceCodec == 0 {
			hot.decode(b, v, n)
			return
		}
		a := reflect.MakeSlice(t, n, n)
		for i := range n {
			pos := b.pos
			if elem(b, a.Index(i)); b.err != nil {
				b.pos = pos
				return
			}
		}
		v.Set(a)
	}
}

// readArrayLength reads the length of an array. ok is false for a null array and
// for a length that is no Int32, which is an error.
func (b *Buffer) readArrayLength() (n int, ok bool) {
	l := b.ReadUint32()
	if b.err != nil || l == null {
		return 0, false
	}
	if l > math.MaxInt32 {
		b.err = fmt.Errorf("%w: %d > %d", errors.ErrArrayTooLarge, l, math.MaxInt32)
		return 0, false
	}
	return int(l), true
}

// emptyStruct reports whether a value of type t has an empty binary
// encoding: a structure without fields (or with nothing but such structures
// in it), or a pointer to one.
func emptyStruct(t reflect.Type) bool { return emptyStructDepth(t, 0) }

func emptyStructDepth(t reflect.Type, depth int) bool {
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct || depth > 8 || t == timeType ||
		t.Implements(binaryDecoder) || reflect.PointerTo(t).Implements(binaryDecoder) {
		return false
	}
	for i := 0; i < t.NumField(); i++ {
		if !emptyStructDepth(t.Field(i).Type, depth+1) {
			return false
		}
	}
	return true
}

func newArrayDecoder(t reflect.Type, made map[reflect.Type]*decodeFunc) decodeFunc {
	octets := t.Elem().Kind() == reflect.Uint8
	var elem decodeFunc
	if !octets {
		elem = makeNewDecoder(t.Elem(), made)
	}
	return func(b *Buffer, v reflect.Value) {
		n, ok := b.readArrayLength()
		v.SetZero()
		if !ok {
			return
		}
		if n > v.Len() {
			b.err = fmt.Errorf("%w: %d > %d", errors.ErrArrayTooLarge, n, v.Len())
			return
		}
		if octets {
			for i, x := range b.ReadN(n) {
				v.Index(i).SetUint(uint64(x))
			}
			return
		}
		a := reflect.New(t).Elem()
		for i := range n {
			pos := b.pos
			if elem(b, a.Index(i)); b.err != nil {
				b.pos = pos
				return
			}
		}
		v.Set(a)
	}
}
