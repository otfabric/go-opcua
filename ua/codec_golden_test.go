// SPDX-License-Identifier: MIT

package ua

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// goldenFill gives every field of v a value that is not its default one.
func goldenFill(v reflect.Value, depth int) {
	k := kindOf(v.Type())
	switch k {
	case kindEnum:
		if v.CanInt() {
			v.SetInt(1)
		} else {
			v.SetUint(1)
		}
		return
	case kindStructPtr:
		if depth < 4 {
			v.Set(reflect.New(v.Type().Elem()))
			goldenFill(v.Elem(), depth+1)
		}
		return
	case kindStruct:
		for i := 0; i < v.NumField(); i++ {
			goldenFill(v.Field(i), depth+1)
		}
		return
	case kindArray:
		if depth < 4 {
			v.Set(reflect.MakeSlice(v.Type(), 2, 2))
			goldenFill(v.Index(0), depth+1)
			goldenFill(v.Index(1), depth+1)
		}
		return
	default:
	}
	var x interface{}
	switch TypeID(k) {
	case TypeIDDateTime:
		x = time.Date(2026, 4, 15, 1, 2, 3, 0, time.UTC)
	case TypeIDByteString:
		x = []byte{1, 2, 3}
	case TypeIDXMLElement:
		e := XMLElement("<a>b</a>")
		if v.Kind() == reflect.Pointer {
			x = &e
		} else {
			x = e
		}
	case TypeIDGUID:
		x = NewGUID("72962B91-FA75-4AE6-8D28-B404DC7DAF63")
	case TypeIDNodeID:
		x = NewStringNodeID(1, "n")
	case TypeIDExpandedNodeID:
		x = NewTwoByteExpandedNodeID(7)
	case TypeIDQualifiedName:
		x = &QualifiedName{NamespaceIndex: 1, Name: "q"}
	case TypeIDLocalizedText:
		x = NewLocalizedTextWithLocale("t", "en")
	case TypeIDExtensionObject:
		x = NewExtensionObject(&Argument{Name: "a", ValueRank: -1})
	case TypeIDVariant:
		x = MustVariant(int32(5))
	case TypeIDDataValue:
		x = &DataValue{EncodingMask: DataValueValue | DataValueStatusCode, Value: MustVariant("v"), Status: StatusBadNoData}
	case TypeIDDiagnosticInfo:
		x = &DiagnosticInfo{EncodingMask: DiagnosticInfoSymbolicID, SymbolicID: 3}
	case TypeIDStatusCode:
		x = StatusBadNoData
	case TypeIDBoolean:
		v.SetBool(true)
		return
	case TypeIDString:
		v.SetString("s")
		return
	case TypeIDFloat, TypeIDDouble:
		v.SetFloat(1.5)
		return
	default:
		if v.CanInt() {
			v.SetInt(9)
		} else {
			v.SetUint(9)
		}
		return
	}
	p := reflect.ValueOf(x)
	if p.Kind() == reflect.Pointer && v.Kind() != reflect.Pointer {
		p = p.Elem()
	}
	v.Set(p)
}

// goldenSum is a digest of the JSON and XML encodings of v.
func goldenSum(t *testing.T, v interface{}) string {
	t.Helper()
	h := sha256.New()
	for _, f := range []JSONForm{JSONCompact, JSONVerbose, JSONLegacyReversible, JSONLegacyNonReversible} {
		b, err := EncodeJSON(v, WithJSONForm(f))
		require.NoError(t, err)
		h.Write(b)
	}
	b, err := EncodeXML(v)
	require.NoError(t, err)
	h.Write(b)
	return fmt.Sprintf("%x", h.Sum(nil)[:8])
}

// TestEncodingsUnchanged: the JSON and XML encodings of the structures of
// namespace 0, none of which has optional fields or is a union, stay what they
// are. testdata/encodings.golden holds a digest per type; UPDATE_GOLDEN=1 writes
// it again after a release of the specification changed a type.
func TestEncodingsUnchanged(t *testing.T) {
	const file = "testdata/encodings.golden"
	var got bytes.Buffer
	for _, v := range codecTypes.registeredStructs() {
		si := codecTypes.structInfo(reflect.TypeOf(v).Elem())
		if !si.generated {
			continue
		}
		zero := goldenSum(t, v)
		goldenFill(reflect.ValueOf(v).Elem(), 0)
		fmt.Fprintln(&got, si.name, zero, goldenSum(t, v))
	}
	if os.Getenv("UPDATE_GOLDEN") != "" {
		require.NoError(t, os.WriteFile(file, got.Bytes(), 0o600))
	}
	want, err := os.ReadFile(file)
	require.NoError(t, err)
	require.Equal(t, strings.Split(string(want), "\n"), strings.Split(got.String(), "\n"))
}
