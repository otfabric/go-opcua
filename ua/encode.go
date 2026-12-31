// SPDX-License-Identifier: MIT

package ua

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"log/slog"
	"math"
	"reflect"
	"sync"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/internal/appcall"
)

// BinaryEncoder is the interface implemented by an object that can
// marshal itself into a binary OPC/UA representation.
type BinaryEncoder interface {
	Encode() ([]byte, error)
}

var binaryEncoder = reflect.TypeFor[BinaryEncoder]()

// Encode returns the UA Binary encoding of v. The result is not shared.
func Encode(v interface{}) ([]byte, error) {
	val := reflect.ValueOf(v)
	return encode(val, traceDepth(0))
}

// encode returns the encoding of val. depth is the nesting depth of the
// enclosing value (see [MaxBinaryNestingDepth]).
func encode(val reflect.Value, depth int) ([]byte, error) {
	return encoded(func(b []byte) ([]byte, error) { return appendValue(b, val, depth) })
}

// encoded returns what f appends, in a slice of its own that is no larger
// than it has to be. f appends to a buffer that is used again.
func encoded(f func([]byte) ([]byte, error)) ([]byte, error) {
	p := encodeBuffers.Get().(*[]byte)
	b, err := f((*p)[:0])
	var out []byte
	if err == nil && len(b) > 0 {
		out = bytes.Clone(b)
	}
	if cap(b) <= maxEncodeBuffer {
		clear(b) // what was encoded may be a secret
		*p = b[:0]
	}
	encodeBuffers.Put(p)
	return out, err
}

// maxEncodeBuffer is the largest buffer that encoded keeps.
const maxEncodeBuffer = 256 << 10

var encodeBuffers = sync.Pool{New: func() any { return new([]byte) }}

// traceCodec is the bit of a depth that makes the codec log the fields of the
// structures. Like [keepForeign] it goes with the depth to the nested values.
const traceCodec = 1 << 29

// traceDepth sets the traceCodec bit of depth if the default logger logs at
// slog.LevelDebug.
func traceDepth(depth int) int {
	if callback.DefaultLogger().Enabled(context.Background(), slog.LevelDebug) {
		return depth | traceCodec
	}
	return depth
}

// appendValue appends the encoding of val to b.
func appendValue(b []byte, val reflect.Value, depth int) ([]byte, error) {
	start := len(b)
	b, err := encoderOf(val.Type())(b, val, depth)
	if depth&traceCodec != 0 {
		callback.DefaultLogger().Debug("dump", "type", val.Type(), "hex", hex.Dump(b[start:]))
	}
	return b, err
}

// appendStruct appends the encoding of w, any value there is an encoding for.
func appendStruct(b []byte, w any, depth int) ([]byte, error) {
	switch x := w.(type) {
	case binaryAppender:
		if appcall.Library(w) {
			return x.appendBinary(b, depth)
		}
	case BinaryEncoder:
	default:
		return appendValue(b, reflect.ValueOf(w), depth)
	}
	return appendEncoder(b, w, depth)
}

// appendEncoder appends what the Encode method of w, a BinaryEncoder, returns.
func appendEncoder(b []byte, w any, depth int) ([]byte, error) {
	var d []byte
	var err error
	if x, ok := w.(depthEncoder); ok {
		d, err = x.encodeDepth(depth)
	} else {
		d, err = appcall.Encode(w.(BinaryEncoder))
	}
	return append(b, d...), err
}

// binaryAppender is implemented by the types of this package that encode
// themselves. A type of the application that embeds one of them has the
// method as well: only for a type of this package it says how to encode it.
type binaryAppender interface {
	// appendBinary appends the encoding of the value to b. depth is the
	// number of the enclosing values that may nest.
	appendBinary(b []byte, depth int) ([]byte, error)
}

// encodeFunc appends the encoding of a value of one type to b.
type encodeFunc func(b []byte, v reflect.Value, depth int) ([]byte, error)

var encoders sync.Map // reflect.Type -> encodeFunc

// encoderOf returns the encodeFunc of t.
func encoderOf(t reflect.Type) encodeFunc {
	if f, ok := encoders.Load(t); ok {
		return f.(encodeFunc)
	}
	made := map[reflect.Type]*encodeFunc{}
	f := makeEncoder(t, made)
	for t, f := range made {
		encoders.LoadOrStore(t, *f)
	}
	return f
}

// makeEncoder returns the encodeFunc of t. made has those of the types that are
// being made: a type may hold values of itself.
func makeEncoder(t reflect.Type, made map[reflect.Type]*encodeFunc) encodeFunc {
	if f, ok := encoders.Load(t); ok {
		return f.(encodeFunc)
	}
	if f, ok := made[t]; ok {
		if *f != nil {
			return *f
		}
		return func(b []byte, v reflect.Value, depth int) ([]byte, error) { return (*f)(b, v, depth) }
	}
	f := new(encodeFunc)
	made[t] = f
	*f = newEncoder(t, made)
	return *f
}

func newEncoder(t reflect.Type, made map[reflect.Type]*encodeFunc) encodeFunc {
	if h, ok := hotStructs[t]; ok {
		if t.Implements(binaryEncoder) {
			return h.encode
		}
		general := newPointerEncoder(t, made)
		return func(b []byte, v reflect.Value, depth int) ([]byte, error) {
			if depth&traceCodec != 0 {
				return general(b, v, depth)
			}
			return h.encode(b, v, depth)
		}
	}
	switch {
	case t == reflect.TypeFor[*ExpandedNodeID]():
		return encodeAs[*ExpandedNodeID]
	case t == reflect.TypeFor[*QualifiedName]():
		return encodeAs[*QualifiedName]
	case t == reflect.TypeFor[*LocalizedText]():
		return encodeAs[*LocalizedText]
	case t == reflect.TypeFor[*GUID]():
		return encodeAs[*GUID]
	case t.Implements(binaryEncoder):
		return func(b []byte, v reflect.Value, depth int) ([]byte, error) {
			return appendEncoder(b, v.Interface(), depth)
		}
	case t == timeType:
		return encodeTime
	case t.ConvertibleTo(timeType):
		return func(b []byte, v reflect.Value, _ int) ([]byte, error) {
			return appendTime(b, v.Convert(timeType).Interface().(time.Time)), nil
		}
	}

	switch t.Kind() {
	case reflect.Bool:
		return func(b []byte, v reflect.Value, _ int) ([]byte, error) { return appendBool(b, v.Bool()), nil }
	case reflect.Int8:
		return func(b []byte, v reflect.Value, _ int) ([]byte, error) { return append(b, byte(v.Int())), nil }
	case reflect.Uint8:
		return func(b []byte, v reflect.Value, _ int) ([]byte, error) { return append(b, byte(v.Uint())), nil }
	case reflect.Int16:
		return func(b []byte, v reflect.Value, _ int) ([]byte, error) { return appendUint16(b, uint16(v.Int())), nil }
	case reflect.Uint16:
		return func(b []byte, v reflect.Value, _ int) ([]byte, error) { return appendUint16(b, uint16(v.Uint())), nil }
	case reflect.Int32:
		return func(b []byte, v reflect.Value, _ int) ([]byte, error) { return appendUint32(b, uint32(v.Int())), nil }
	case reflect.Uint32:
		return func(b []byte, v reflect.Value, _ int) ([]byte, error) { return appendUint32(b, uint32(v.Uint())), nil }
	case reflect.Int64:
		return func(b []byte, v reflect.Value, _ int) ([]byte, error) { return appendUint64(b, uint64(v.Int())), nil }
	case reflect.Uint64:
		return func(b []byte, v reflect.Value, _ int) ([]byte, error) { return appendUint64(b, v.Uint()), nil }
	case reflect.Float32:
		return func(b []byte, v reflect.Value, _ int) ([]byte, error) {
			return appendFloat32(b, float32(v.Float())), nil
		}
	case reflect.Float64:
		return func(b []byte, v reflect.Value, _ int) ([]byte, error) { return appendFloat64(b, v.Float()), nil }
	case reflect.String:
		return func(b []byte, v reflect.Value, _ int) ([]byte, error) { return appendString(b, v.String()) }
	case reflect.Pointer:
		return newPointerEncoder(t, made)
	case reflect.Struct:
		return newStructEncoder(t, made)
	case reflect.Slice, reflect.Array:
		return newArrayEncoder(t, made)
	default:
		return func([]byte, reflect.Value, int) ([]byte, error) {
			return nil, fmt.Errorf("%w: %s", errors.ErrUnsupportedType, t)
		}
	}
}

// encodeAs is the encodeFunc of T, a type of this package.
func encodeAs[T binaryAppender](b []byte, v reflect.Value, depth int) ([]byte, error) {
	return v.Interface().(T).appendBinary(b, depth)
}

func encodeTime(b []byte, v reflect.Value, _ int) ([]byte, error) {
	if v.CanAddr() {
		// The value itself would be copied to the heap.
		return appendTime(b, *v.Addr().Interface().(*time.Time)), nil
	}
	return appendTime(b, v.Interface().(time.Time)), nil
}

func newPointerEncoder(t reflect.Type, made map[reflect.Type]*encodeFunc) encodeFunc {
	elem := makeEncoder(t.Elem(), made)
	zero := reflect.Zero(t.Elem())
	return func(b []byte, v reflect.Value, depth int) ([]byte, error) {
		if v.IsNil() {
			// Encode the zero value so the output is symmetric with
			// decode, which always allocates and reads pointer fields.
			// Writing nothing here corrupts the stream whenever a pointer
			// field is left nil.
			return elem(b, zero, depth)
		}
		return elem(b, v.Elem(), depth)
	}
}

func newStructEncoder(t reflect.Type, made map[reflect.Type]*encodeFunc) encodeFunc {
	fields := make([]encodeFunc, t.NumField())
	for i := range fields {
		fields[i] = makeEncoder(t.Field(i).Type, made)
	}
	return func(b []byte, v reflect.Value, depth int) ([]byte, error) {
		var err error
		for i, f := range fields {
			start := len(b)
			if b, err = f(b, v.Field(i), depth); err != nil {
				return b, err
			}
			if depth&traceCodec != 0 {
				ft := t.Field(i)
				callback.DefaultLogger().Debug("encode", "name", t.String()+"."+ft.Name, "type", ft.Type, "bytes", len(b)-start)
			}
		}
		return b, nil
	}
}

func newArrayEncoder(t reflect.Type, made map[reflect.Type]*encodeFunc) encodeFunc {
	slice := t.Kind() == reflect.Slice
	if t.Elem().Kind() == reflect.Uint8 {
		return func(b []byte, v reflect.Value, _ int) ([]byte, error) {
			if slice {
				if v.IsNil() {
					return appendUint32(b, null), nil
				}
				return appendByteString(b, v.Bytes())
			}
			b = appendUint32(b, uint32(v.Len())) // an array type of the program
			for i := range v.Len() {
				b = append(b, byte(v.Index(i).Uint()))
			}
			return b, nil
		}
	}
	elem := makeEncoder(t.Elem(), made)
	hot, isHot := hotSlices[t]
	return func(b []byte, v reflect.Value, depth int) ([]byte, error) {
		if slice && v.IsNil() {
			return appendUint32(b, null), nil
		}
		n := v.Len()
		if n > math.MaxInt32 {
			return b, fmt.Errorf("%w: %d > %d", errors.ErrArrayTooLarge, n, math.MaxInt32)
		}
		if isHot && depth&traceCodec == 0 {
			return hot.encode(b, v, depth)
		}
		b = appendUint32(b, uint32(n))
		var err error
		for i := range n {
			if b, err = elem(b, v.Index(i), depth); err != nil {
				return b, err
			}
		}
		return b, nil
	}
}
