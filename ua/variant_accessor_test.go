// SPDX-License-Identifier: MIT

package ua

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/errors"
)

// TestVariant_AccessorsOfArrays: the scalar accessors of an array, an empty and
// a null one as well, give what they give for another type.
func TestVariant_AccessorsOfArrays(t *testing.T) {
	zero := map[string]func(*Variant) any{
		"Bool":            func(v *Variant) any { return v.Bool() },
		"Float":           func(v *Variant) any { return v.Float() },
		"Int":             func(v *Variant) any { return v.Int() },
		"Uint":            func(v *Variant) any { return v.Uint() },
		"ByteString":      func(v *Variant) any { return v.ByteString() },
		"DataValue":       func(v *Variant) any { return v.DataValue() },
		"DiagnosticInfo":  func(v *Variant) any { return v.DiagnosticInfo() },
		"ExpandedNodeID":  func(v *Variant) any { return v.ExpandedNodeID() },
		"ExtensionObject": func(v *Variant) any { return v.ExtensionObject() },
		"GUID":            func(v *Variant) any { return v.GUID() },
		"LocalizedText":   func(v *Variant) any { return v.LocalizedText() },
		"NodeID":          func(v *Variant) any { return v.NodeID() },
		"QualifiedName":   func(v *Variant) any { return v.QualifiedName() },
		"Time":            func(v *Variant) any { return v.Time() },
		"Variant":         func(v *Variant) any { return v.Variant() },
		"XMLElement":      func(v *Variant) any { return v.XMLElement() },
	}
	length := map[string][]byte{"empty": {0, 0, 0, 0}, "null": {0xff, 0xff, 0xff, 0xff}}
	for typ := TypeIDBoolean; typ <= TypeIDDiagnosticInfo; typ++ {
		for name, n := range length {
			t.Run(fmt.Sprintf("%s/%s", typ, name), func(t *testing.T) {
				v := new(Variant)
				_, err := v.Decode(append([]byte{VariantArrayValues | byte(typ)}, n...))
				require.NoError(t, err)
				for accessor, get := range zero {
					require.Zero(t, get(v), accessor)
				}
				require.Equal(t, StatusBadTypeMismatch, v.StatusCode())
				require.Empty(t, v.ByteArray())
			})
		}
	}
	for name, v := range map[string]*Variant{
		"nil": nil, "array": MustVariant([]int32{1}), "matrix": MustVariant([][]bool{{true}}), "null": MustVariant(nil),
		"null ExpandedNodeId": MustVariant((*ExpandedNodeID)(nil)),
	} {
		for accessor, get := range zero {
			require.Zero(t, get(v), "%s of %s", accessor, name)
		}
		require.Equal(t, StatusBadTypeMismatch, v.StatusCode())
	}
}

// TestVariant_Nil: a nil Variant, which a DataValue without a value has, is a
// null Variant.
func TestVariant_Nil(t *testing.T) {
	var v *Variant
	require.Nil(t, v.Value())
	require.Equal(t, TypeIDNull, v.Type())
	require.Zero(t, v.EncodingMask())
	require.False(t, v.IsArray())
	require.Zero(t, v.ArrayLength())
	require.Nil(t, v.ArrayDimensions())
	require.Nil(t, v.ByteArray())
	require.Equal(t, "null", v.String())
	_, err := VariantAs[int32](v)
	require.ErrorIs(t, err, errors.ErrUnsupportedType)
}

// TestVariant_AccessorsOfScalars: a scalar has a value with the accessors of its
// type only.
func TestVariant_AccessorsOfScalars(t *testing.T) {
	require.True(t, MustVariant(true).Bool())
	require.Equal(t, 1.5, MustVariant(float32(1.5)).Float())
	require.Equal(t, 2.5, MustVariant(2.5).Float())
	require.Equal(t, int64(-1), MustVariant(int8(-1)).Int())
	require.Equal(t, int64(-2), MustVariant(int16(-2)).Int())
	require.Equal(t, int64(-3), MustVariant(int32(-3)).Int())
	require.Equal(t, int64(-4), MustVariant(int64(-4)).Int())
	require.Equal(t, uint64(1), MustVariant(uint8(1)).Uint())
	require.Equal(t, uint64(2), MustVariant(uint16(2)).Uint())
	require.Equal(t, uint64(3), MustVariant(uint32(3)).Uint())
	require.Equal(t, uint64(4), MustVariant(uint64(4)).Uint())
	require.Equal(t, []byte{1}, MustVariant([]byte{1}).ByteString())
	require.Nil(t, MustVariant(ByteArray{1}).ByteString())
	require.Equal(t, ByteArray{1}, MustVariant(ByteArray{1}).ByteArray())
	require.Nil(t, MustVariant([]ByteArray{{1}}).ByteArray())
	require.Nil(t, MustVariant([]byte{1}).ByteArray())
	dv, di, eo := &DataValue{}, &DiagnosticInfo{}, &ExtensionObject{}
	require.Same(t, dv, MustVariant(dv).DataValue())
	require.Same(t, di, MustVariant(di).DiagnosticInfo())
	require.Same(t, eo, MustVariant(eo).ExtensionObject())
	en := NewNumericExpandedNodeID(1, 2)
	require.Same(t, en, MustVariant(en).ExpandedNodeID())
	require.Same(t, en.NodeID, MustVariant(en).NodeID())
	n, g, lt, qn := NewNumericNodeID(1, 2), NewGUID("00000000-0000-0000-0000-000000000001"), &LocalizedText{}, &QualifiedName{}
	require.Same(t, n, MustVariant(n).NodeID())
	require.Same(t, g, MustVariant(g).GUID())
	require.Same(t, lt, MustVariant(lt).LocalizedText())
	require.Same(t, qn, MustVariant(qn).QualifiedName())
	require.Equal(t, StatusBadTimeout, MustVariant(StatusBadTimeout).StatusCode())
	now := time.Now()
	require.Equal(t, now, MustVariant(now).Time())
	inner := MustVariant(true)
	require.Same(t, inner, MustVariant(inner).Variant())
	require.Equal(t, XMLElement("<a/>"), MustVariant(XMLElement("<a/>")).XMLElement())
}
