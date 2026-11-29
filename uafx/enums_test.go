// SPDX-License-Identifier: MIT

package uafx

import (
	"fmt"
	"reflect"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

// The values of the UAFX Enumerations have their names in the VerboseEncoding
// and in XML, "<name>_<value>" (Part 6 §5.4.4.2, §5.3.3), and those of the
// OptionSets are numbers.
func TestEnumNames(t *testing.T) {
	n := 0
	for _, s := range generatedSchema {
		if !s.enum {
			continue
		}
		n++
		for _, v := range s.values {
			typ := reflect.TypeOf(s.zero)
			x := reflect.ValueOf(v.value).Convert(typ).Interface()
			want := fmt.Sprintf("%s_%d", v.name, v.value)
			quoted := `"` + want + `"`
			if s.optionSet {
				want = fmt.Sprint(v.value)
				quoted = want
			}
			b, err := ua.EncodeJSON(x, ua.WithJSONForm(ua.JSONVerbose))
			require.NoError(t, err)
			require.Equal(t, quoted, string(b), s.name)
			back := reflect.New(typ)
			require.NoError(t, ua.DecodeJSON(b, back.Interface()))
			require.Equal(t, x, back.Elem().Interface())
			b, err = ua.EncodeJSON(x)
			require.NoError(t, err)
			require.Equal(t, fmt.Sprint(v.value), string(b), s.name)
			doc, err := ua.EncodeXML(x)
			require.NoError(t, err)
			require.Contains(t, string(doc), ">"+want+"<", s.name)
		}
	}
	require.Equal(t, 18, n)
}
