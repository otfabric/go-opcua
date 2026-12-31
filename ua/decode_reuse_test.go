// SPDX-License-Identifier: MIT

package ua

import (
	"fmt"
	"math/rand"
	"reflect"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"pgregory.net/rapid"
)

// The properties in this file have one shape: a value b that is decoded into a
// variable that held a is the value b decoded into a new variable.

// reused is a structure with the kinds of fields that the generated ones do
// not have: arrays, and structures that are not behind a pointer.
type reused struct {
	Octets  [4]byte
	Numbers [3]uint32
	Names   [2]*QualifiedName
	Bytes   []byte
	Ints    []int32
	Strings []string
	Inner   struct {
		Time  time.Time
		Value *Variant
		List  []uint32
	}
}

// decodeInto are the ways to decode into a variable of the caller.
var decodeInto = map[string]func(b []byte, v any) error{
	"Decode": func(b []byte, v any) error { _, err := Decode(b, v); return err },
	"ReadStruct": func(b []byte, v any) error {
		buf := NewBuffer(b)
		buf.ReadStruct(v)
		return buf.Error()
	},
	"method": func(b []byte, v any) error {
		if d, ok := v.(BinaryDecoder); ok {
			_, err := d.Decode(b)
			return err
		}
		_, err := Decode(b, v)
		return err
	},
}

// checkReuse decodes b, a pointer to a value, into a variable that held a.
func checkReuse(a, b any) error {
	was, err := Encode(a)
	if err != nil {
		return fmt.Errorf("encode the first value: %w", err)
	}
	is, err := Encode(b)
	if err != nil {
		return fmt.Errorf("encode the second value: %w", err)
	}
	for name, decode := range decodeInto {
		want, got := reflect.New(reflect.TypeOf(b).Elem()).Interface(), reflect.New(reflect.TypeOf(b).Elem()).Interface()
		if err := decode(is, want); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if err := decode(was, got); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if err := decode(is, got); err != nil {
			return fmt.Errorf("%s again: %w", name, err)
		}
		// The text has every field, also those that are not exported, and is
		// the same for two NaN.
		if w, g := dump(want), dump(got); w != g {
			return fmt.Errorf("%s keeps a part of the previous value\n want: %s\n got:  %s", name, w, g)
		}
	}
	return checkReuseText(a, b)
}

// checkReuseText is checkReuse for the JSON and the XML encoding.
func checkReuseText(a, b any) error {
	for name, codec := range map[string]struct {
		encode func(any, ...CodecOption) ([]byte, error)
		decode func([]byte, any, ...CodecOption) error
	}{
		"json": {EncodeJSON, DecodeJSON},
		"xml":  {EncodeXML, DecodeXML},
	} {
		was, err := codec.encode(a)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		is, err := codec.encode(b)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		want, got := reflect.New(reflect.TypeOf(b).Elem()).Interface(), reflect.New(reflect.TypeOf(b).Elem()).Interface()
		for _, step := range []struct {
			doc []byte
			v   any
		}{{is, want}, {was, got}, {is, got}} {
			if err := codec.decode(step.doc, step.v); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
		}
		if w, g := dump(want), dump(got); w != g {
			return fmt.Errorf("%s keeps a part of the previous value\n want: %s\n got:  %s", name, w, g)
		}
	}
	return nil
}

// dump writes v with everything that it points to.
func dump(v any) string { return fmt.Sprint(dumpValue(reflect.ValueOf(v))) }

func dumpValue(v reflect.Value) any {
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		if v.IsNil() {
			return "nil"
		}
		return []any{v.Elem().Type().String(), dumpValue(v.Elem())}
	case reflect.Struct:
		out := make([]any, v.NumField())
		for i := range out {
			out[i] = dumpValue(v.Field(i))
		}
		return out
	case reflect.Slice, reflect.Array:
		if v.Kind() == reflect.Slice && v.IsNil() {
			return "null"
		}
		out := make([]any, v.Len())
		for i := range out {
			out[i] = dumpValue(v.Index(i))
		}
		return out
	default:
		return fmt.Sprintf("%#v", v)
	}
}

// builtins returns a pointer to a random value of each built-in type that
// decodes itself, by its name.
var builtins = map[string]func(g *valueGen) any{
	"NodeID":          func(g *valueGen) any { return g.nodeID() },
	"ExpandedNodeID":  func(g *valueGen) any { return g.expandedNodeID() },
	"QualifiedName":   func(g *valueGen) any { return g.scalar(TypeIDQualifiedName, 0) },
	"LocalizedText":   func(g *valueGen) any { return g.localizedText() },
	"GUID":            func(g *valueGen) any { return g.guid() },
	"XMLElement":      func(g *valueGen) any { x := g.scalar(TypeIDXMLElement, 0).(XMLElement); return &x },
	"Variant":         func(g *valueGen) any { return g.variant(0) },
	"DataValue":       func(g *valueGen) any { return g.dataValue(0) },
	"DiagnosticInfo":  func(g *valueGen) any { return g.diagnosticInfo(0) },
	"ExtensionObject": func(g *valueGen) any { return g.extensionObject(0) },
}

func TestProperty_DecodeIntoUsedBuiltin(t *testing.T) {
	require.Len(t, builtins, len(newValues)+1, "the types that decode themselves, and XMLElement")
	for name, value := range builtins {
		t.Run(name, func(t *testing.T) {
			rapid.Check(t, func(rt *rapid.T) {
				g := &valueGen{src: rapidRand{rt}, maxDepth: 2}
				if err := checkReuse(value(g), value(g)); err != nil {
					rt.Fatal(err)
				}
			})
		})
	}
}

// TestEveryStructureDecodeIntoUsed: every registered structure, and one with
// the other kinds of fields.
func TestEveryStructureDecodeIntoUsed(t *testing.T) {
	for i, zero := range codecTypes.registeredStructs() {
		typ := reflect.TypeOf(zero).Elem()
		g := &valueGen{src: mathRand{rand.New(rand.NewSource(int64(i) + 1))}, maxDepth: 1}
		values := []any{reflect.New(typ).Interface()}
		for range 3 {
			v := reflect.New(typ)
			g.fill(v.Elem(), 0)
			values = append(values, v.Interface())
		}
		for _, a := range values {
			for _, b := range values {
				if _, err := Encode(b); err != nil {
					continue // the zero value of a type with a required field
				}
				if _, err := Encode(a); err != nil {
					continue
				}
				require.NoError(t, checkReuse(a, b), "%s", typ)
			}
		}
	}
}

func TestDecodeIntoUsedArrays(t *testing.T) {
	full := &reused{
		Octets: [4]byte{1, 2, 3, 4}, Numbers: [3]uint32{1, 2, 3},
		Names: [2]*QualifiedName{{Name: "a"}, {Name: "b"}},
		Bytes: []byte{1}, Ints: []int32{1}, Strings: []string{"a"},
	}
	full.Inner.Time, full.Inner.Value, full.Inner.List = time.Unix(1, 0).UTC(), MustVariant(int32(1)), []uint32{1}
	was, err := Encode(full)
	require.NoError(t, err)

	null := []byte{0xff, 0xff, 0xff, 0xff}
	one := func(b ...byte) []byte { return append([]byte{1, 0, 0, 0}, b...) }
	inner := append(make([]byte, 8+1), null...)
	for name, parts := range map[string][][]byte{
		"null":    {null, null, null, null, null, null, inner},
		"shorter": {one(9), one(9, 0, 0, 0), one(0, 0, 0xff, 0xff, 0xff, 0xff), null, null, null, inner},
	} {
		var is []byte
		for _, p := range parts {
			is = append(is, p...)
		}
		want, got := new(reused), new(reused)
		_, err = Decode(is, want)
		require.NoError(t, err, name)
		_, err = Decode(was, got)
		require.NoError(t, err, name)
		require.Equal(t, dump(full), dump(got), name)
		_, err = Decode(is, got)
		require.NoError(t, err, name)
		require.Equal(t, dump(want), dump(got), name)
	}
}

// TestDecodeIntoUsedKeepsPrevious: what the caller took from the previous
// value is not changed by the next one.
func TestDecodeIntoUsedKeepsPrevious(t *testing.T) {
	first, err := Encode(&DataValue{EncodingMask: DataValueValue, Value: MustVariant([]int32{1, 2})})
	require.NoError(t, err)
	second, err := Encode(&DataValue{EncodingMask: DataValueValue, Value: MustVariant([]int32{3, 4})})
	require.NoError(t, err)
	var d DataValue
	_, err = d.Decode(first)
	require.NoError(t, err)
	kept := d.Value
	_, err = d.Decode(second)
	require.NoError(t, err)
	require.Equal(t, []int32{1, 2}, kept.Value())
	require.Equal(t, []int32{3, 4}, d.Value.Value())
}
