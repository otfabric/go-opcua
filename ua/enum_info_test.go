// SPDX-License-Identifier: MIT

package ua

import (
	"reflect"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

type (
	testEnum      int32
	testNamedEnum int32
	testOptionSet uint32
)

// The values of a registered Enumeration are "<name>_<value>", a value without
// a name is a string (Part 6 §5.4.4.2), and an OptionSet is a number.
func TestRegisterEnumInfo(t *testing.T) {
	enc := func(v any, form JSONForm) string {
		b, err := EncodeJSON(v, WithJSONForm(form))
		require.NoError(t, err)
		return string(b)
	}
	require.Equal(t, `1`, enc(testEnum(1), JSONVerbose), "not registered")
	RegisterEnumInfo(testEnum(0), EnumInfo{Values: []EnumValue{{"Off", 0}, {"On", 1}}})
	RegisterEnumInfo(testNamedEnum(0), EnumInfo{Name: "NamedEnum", Values: []EnumValue{{"Off", 0}}})
	RegisterEnumInfo(testOptionSet(0), EnumInfo{OptionSet: true, Values: []EnumValue{{"Bit", 1}}})

	require.Equal(t, `"On_1"`, enc(testEnum(1), JSONVerbose))
	require.Equal(t, `"7"`, enc(testEnum(7), JSONVerbose))
	require.Equal(t, `1`, enc(testEnum(1), JSONCompact))
	require.Equal(t, `1`, enc(testOptionSet(1), JSONVerbose))
	require.Equal(t, "ListOftestEnum", typeName(reflect.TypeFor[[]testEnum]()))
	require.Equal(t, "ListOfNamedEnum", typeName(reflect.TypeFor[[]testNamedEnum]()))

	var got []testEnum
	require.NoError(t, DecodeJSON([]byte(`["On_1",0,"Off"]`), &got))
	require.Equal(t, []testEnum{1, 0, 0}, got)
	x, err := EncodeXML([]testEnum{1})
	require.NoError(t, err)
	require.Contains(t, string(x), ">On_1<")

	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			RegisterEnumInfo(testEnum(0), EnumInfo{Values: []EnumValue{{"Off", 0}, {"On", 1}}})
			_, _ = EncodeJSON(testEnum(1), WithJSONForm(JSONVerbose))
		})
	}
	wg.Wait()
}
