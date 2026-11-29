// SPDX-License-Identifier: MIT

package server

import (
	"math"
	"reflect"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// TestConversions: Table 121 of Part 4 §7.7.3.
func TestConversions(t *testing.T) {
	for from, row := range conversions {
		require.Len(t, row, len(conversionTargets), "%v", from)
		for i, to := range conversionTargets {
			require.Equal(t, from == to, row[i] == '-', "%v to %v", from, to)
		}
	}
	require.Equal(t, byte('I'), conversion(ua.TypeIDInt32, ua.TypeIDDouble))
	require.Equal(t, byte('E'), conversion(ua.TypeIDDouble, ua.TypeIDInt32))
	require.Equal(t, byte('X'), conversion(ua.TypeIDInt32, ua.TypeIDDateTime))
	require.Equal(t, byte('X'), conversion(ua.TypeIDXMLElement, ua.TypeIDString))
	require.Equal(t, byte('X'), conversion(ua.TypeIDInt32, ua.TypeIDVariant))
}

// TestCastVariantValues: the rules of Part 4 §7.7.3 for each conversion.
func TestCastVariantValues(t *testing.T) {
	guid := ua.NewGUID("72962B91-FA75-4AE6-8D28-B404DC7DAF63")
	gb, err := guid.Encode()
	require.NoError(t, err)
	node := ua.NewStringNodeID(2, "a;b=c")
	when := time.Date(2026, 11, 29, 1, 2, 3, 5e6, time.UTC)
	for name, tc := range map[string]struct {
		in   any
		to   ua.TypeID
		want any // nil for a conversion error
	}{
		"same type":                {int32(3), ua.TypeIDInt32, int32(3)},
		"no conversion":            {when, ua.TypeIDInt64, nil},
		"true":                     {true, ua.TypeIDDouble, float64(1)},
		"false":                    {false, ua.TypeIDUint16, uint16(0)},
		"true to String":           {true, ua.TypeIDString, "1"},
		"false to String":          {false, ua.TypeIDString, "0"},
		"zero to Boolean":          {float64(0), ua.TypeIDBoolean, false},
		"number to Boolean":        {int8(-3), ua.TypeIDBoolean, true},
		"TRUE":                     {"TRUE", ua.TypeIDBoolean, true},
		"1":                        {"1", ua.TypeIDBoolean, true},
		"False":                    {"False", ua.TypeIDBoolean, false},
		"0":                        {"0", ua.TypeIDBoolean, false},
		"2":                        {"2", ua.TypeIDBoolean, nil},
		"Int16 to SByte":           {int16(-128), ua.TypeIDSByte, int8(-128)},
		"Int16 too large":          {int16(128), ua.TypeIDSByte, nil},
		"negative to unsigned":     {int16(-1), ua.TypeIDUint16, nil},
		"Int32 to UInt64":          {int32(7), ua.TypeIDUint64, uint64(7)},
		"Int32 to Float":           {int32(7), ua.TypeIDFloat, float32(7)},
		"UInt16 to Byte":           {uint16(255), ua.TypeIDByte, uint8(255)},
		"UInt16 too large":         {uint16(256), ua.TypeIDByte, nil},
		"UInt64 to Int64":          {uint64(5), ua.TypeIDInt64, int64(5)},
		"UInt64 too large":         {uint64(1) << 63, ua.TypeIDInt64, nil},
		"UInt32 to Int16":          {uint32(1 << 15), ua.TypeIDInt16, nil},
		"UInt64 to Double":         {uint64(3), ua.TypeIDDouble, float64(3)},
		"Double rounds":            {float64(1.5), ua.TypeIDInt32, int32(2)},
		"Double rounds down":       {float64(1.4), ua.TypeIDByte, uint8(1)},
		"Double to UInt64":         {float64(1 << 63), ua.TypeIDUint64, uint64(1) << 63},
		"Double too large":         {float64(1 << 63), ua.TypeIDInt64, nil},
		"Double far too large":     {float64(1e30), ua.TypeIDUint64, nil},
		"negative Double":          {float64(-0.1), ua.TypeIDUint32, nil},
		"Double out of Int32":      {float64(1e10), ua.TypeIDInt32, nil},
		"NaN":                      {math.NaN(), ua.TypeIDInt32, nil},
		"Double to Float":          {float64(0.5), ua.TypeIDFloat, float32(0.5)},
		"Double out of Float":      {float64(1e300), ua.TypeIDFloat, nil},
		"text to Int32":            {"-12", ua.TypeIDInt32, int32(-12)},
		"text out of Int32":        {"2147483648", ua.TypeIDInt32, nil},
		"text to Byte":             {"12", ua.TypeIDByte, uint8(12)},
		"text out of Byte":         {"256", ua.TypeIDByte, nil},
		"text to Double":           {"1.5E2", ua.TypeIDDouble, float64(150)},
		"text of no number":        {"x", ua.TypeIDFloat, nil},
		"Float to text":            {float32(0.1), ua.TypeIDString, "0.1"},
		"Double to text":           {float64(2.5), ua.TypeIDString, "2.5"},
		"Int64 to text":            {int64(-5), ua.TypeIDString, "-5"},
		"StatusCode to UInt16":     {ua.StatusBadNodeIDUnknown, ua.TypeIDUint16, uint16(0x8034)},
		"StatusCode to Int32":      {ua.StatusBadNodeIDUnknown, ua.TypeIDInt32, int32(math.MinInt32 + 0x340000)},
		"StatusCode to UInt32":     {ua.StatusBadNodeIDUnknown, ua.TypeIDUint32, uint32(0x80340000)},
		"StatusCode to Int64":      {ua.StatusBadNodeIDUnknown, ua.TypeIDInt64, int64(0x80340000)},
		"UInt16 to StatusCode":     {uint16(0x8034), ua.TypeIDStatusCode, ua.StatusBadNodeIDUnknown},
		"Int32 to StatusCode":      {int32(math.MinInt32 + 0x340000), ua.TypeIDStatusCode, ua.StatusBadNodeIDUnknown},
		"UInt32 to StatusCode":     {uint32(0x80340000), ua.TypeIDStatusCode, ua.StatusBadNodeIDUnknown},
		"Int64 out of StatusCode":  {int64(-1), ua.TypeIDStatusCode, nil},
		"DateTime to text":         {when, ua.TypeIDString, "2026-11-29T01:02:03.005Z"},
		"text to DateTime":         {"2026-11-29T01:02:03.005Z", ua.TypeIDDateTime, when},
		"text of no DateTime":      {"yesterday", ua.TypeIDDateTime, nil},
		"ByteString to text":       {[]byte{0xAB, 1}, ua.TypeIDString, "AB01"},
		"ByteString to Guid":       {gb, ua.TypeIDGUID, guid},
		"short ByteString to Guid": {gb[:15], ua.TypeIDGUID, nil},
		"long ByteString to Guid":  {append(gb[:16:16], 0), ua.TypeIDGUID, nil},
		"Guid to ByteString":       {guid, ua.TypeIDByteString, gb},
		"Guid to text":             {guid, ua.TypeIDString, "72962B91-FA75-4AE6-8D28-B404DC7DAF63"},
		"no Guid to text":          {&ua.GUID{}, ua.TypeIDString, nil},
		"null Guid":                {(*ua.GUID)(nil), ua.TypeIDString, nil},
		"text to Guid":             {"72962B91-FA75-4AE6-8D28-B404DC7DAF63", ua.TypeIDGUID, guid},
		"text of no Guid":          {"x", ua.TypeIDGUID, nil},
		"NodeId to text":           {node, ua.TypeIDString, "ns=2;s=a;b=c"},
		"text to NodeId":           {"ns=2;s=a;b=c", ua.TypeIDNodeID, node},
		"text to NodeId of ns 0":   {"s=x", ua.TypeIDNodeID, ua.NewStringNodeID(0, "x")},
		"text of no NodeId":        {"x", ua.TypeIDNodeID, nil},
		"text of a bad NodeId":     {"ns=x;i=1", ua.TypeIDNodeID, nil},
		"NodeId to ExpandedNodeId": {node, ua.TypeIDExpandedNodeID, ua.NewExpandedNodeID(node, "", 0)},
		"ExpandedNodeId to NodeId": {ua.NewExpandedNodeID(node, "", 0), ua.TypeIDNodeID, node},
		"of another server":        {ua.NewExpandedNodeID(node, "", 1), ua.TypeIDNodeID, nil},
		"of a namespace URI":       {ua.NewExpandedNodeID(node, "urn:x", 0), ua.TypeIDNodeID, nil},
		"null ExpandedNodeId":      {&ua.ExpandedNodeID{}, ua.TypeIDNodeID, nil},
		"null ExpandedNodeId text": {&ua.ExpandedNodeID{}, ua.TypeIDString, nil},
		"ExpandedNodeId to text":   {ua.NewExpandedNodeID(node, "urn:a;b%", 3), ua.TypeIDString, "svr=3;nsu=urn:a%3Bb%25;s=a;b=c"},
		"ExpandedNodeId ns 0":      {ua.NewExpandedNodeID(ua.NewNumericNodeID(0, 85), "urn:x", 0), ua.TypeIDString, "nsu=urn:x;i=85"},
		"local ExpandedNodeId":     {ua.NewExpandedNodeID(node, "", 0), ua.TypeIDString, "ns=2;s=a;b=c"},
		"text to ExpandedNodeId": {"svr=3;nsu=urn:a%3Bb%25;s=7", ua.TypeIDExpandedNodeID,
			ua.NewExpandedNodeID(ua.NewStringNodeID(0, "7"), "urn:a;b%", 3)},
		"text of a bad server":         {"svr=x;i=7", ua.TypeIDExpandedNodeID, nil},
		"text of no ExpandedNodeId":    {"nsu=urn:x", ua.TypeIDExpandedNodeID, nil},
		"LocalizedText to text":        {ua.NewLocalizedTextWithLocale("hallo", "nl"), ua.TypeIDString, "hallo"},
		"text to LocalizedText":        {"x", ua.TypeIDLocalizedText, ua.NewLocalizedText("x")},
		"QualifiedName to text":        {&ua.QualifiedName{NamespaceIndex: 3, Name: "n"}, ua.TypeIDString, "n"},
		"QualifiedName to Localized":   {&ua.QualifiedName{NamespaceIndex: 3, Name: "n"}, ua.TypeIDLocalizedText, ua.NewLocalizedText("n")},
		"text to QualifiedName":        {"n", ua.TypeIDQualifiedName, &ua.QualifiedName{Name: "n"}},
		"array":                        {[]int32{1, 2}, ua.TypeIDString, []string{"1", "2"}},
		"array of Byte":                {[]int32{1, 2}, ua.TypeIDByte, ua.ByteArray{1, 2}},
		"array with an error":          {[]string{"1", "x"}, ua.TypeIDInt32, nil},
		"empty array":                  {[]string{}, ua.TypeIDInt32, []int32{}},
		"matrix":                       {[][]int32{{1, 2}, {3, 4}}, ua.TypeIDDouble, [][]float64{{1, 2}, {3, 4}}},
		"matrix with an error":         {[][]int32{{1, 2}, {3, -4}}, ua.TypeIDUint16, nil},
		"array of null Guids":          {[]*ua.GUID{nil}, ua.TypeIDString, nil},
		"array of XmlElements":         {[]ua.XMLElement{"<a/>"}, ua.TypeIDString, nil},
		"array of NodeIds to Expanded": {[]*ua.NodeID{node}, ua.TypeIDExpandedNodeID, []*ua.ExpandedNodeID{ua.NewExpandedNodeID(node, "", 0)}},
	} {
		t.Run(name, func(t *testing.T) {
			got := castVariant(ua.MustVariant(tc.in), tc.to)
			if tc.want == nil {
				require.Nil(t, got)
				return
			}
			require.NotNil(t, got)
			require.Equal(t, tc.to, got.Type())
			require.Equal(t, tc.want, got.Value())
		})
	}
	_, ok := convertValue(reflect.ValueOf(int32(1)), ua.TypeIDString, 1)
	require.False(t, ok, "no array")
}

// TestCommonOperands: the implicit conversions of two operands (Part 4 §7.7.3,
// Tables 121 and 122).
func TestCommonOperands(t *testing.T) {
	guid := ua.NewGUID("72962B91-FA75-4AE6-8D28-B404DC7DAF63")
	node := ua.NewStringNodeID(2, "x")
	for name, tc := range map[string]struct {
		a, b any
		typ  ua.TypeID // 0 for none
	}{
		"same":                   {int32(1), int32(2), ua.TypeIDInt32},
		"Int32 and Double":       {int32(1), float64(2), ua.TypeIDDouble},
		"Double and Int32":       {float64(2), int32(1), ua.TypeIDDouble},
		"UInt64 and Int64":       {uint64(1), int64(2), ua.TypeIDInt64},
		"UInt64 out of Int64":    {uint64(math.MaxUint64), int64(2), 0},
		"text and number":        {"12", uint16(12), ua.TypeIDUint16},
		"text of no number":      {"x", uint16(12), 0},
		"text and Guid":          {guid.String(), guid, ua.TypeIDGUID},
		"NodeId and Expanded":    {node, ua.NewExpandedNodeID(node, "", 0), ua.TypeIDExpandedNodeID},
		"names":                  {&ua.QualifiedName{Name: "x"}, ua.NewLocalizedText("x"), ua.TypeIDLocalizedText},
		"LocalizedText and text": {ua.NewLocalizedText("x"), "x", ua.TypeIDString},
		"no conversion":          {guid, int32(1), 0},
		"no precedence":          {[]byte{1}, "01", 0},
		"DateTime and text":      {time.Now(), "x", 0},
		"array of one":           {[]int32{1}, int64(1), ua.TypeIDInt64},
		"array of two":           {int64(1), []int32{1, 2}, 0},
		"matrix of one":          {int64(1), [][]int32{{1}}, 0},
		"array of null":          {[]*ua.NodeID{nil}, node, 0},
		"arrays":                 {[]int32{1}, []int64{1}, ua.TypeIDInt64},
	} {
		t.Run(name, func(t *testing.T) {
			a, b, ok := commonOperands(ua.MustVariant(tc.a), ua.MustVariant(tc.b))
			require.Equal(t, tc.typ != 0, ok)
			if ok {
				require.Equal(t, tc.typ, a.Type())
				require.Equal(t, tc.typ, b.Type())
			}
		})
	}
}

// TestVariantComparison: Equals and the ordering operators of Part 4 Table 118.
func TestVariantComparison(t *testing.T) {
	node := ua.NewStringNodeID(2, "x")
	when := time.Date(2026, 11, 29, 1, 2, 3, 0, time.UTC)
	for name, tc := range map[string]struct {
		a, b any
		eq   bool
	}{
		"numbers":                {int32(1), float32(1), true},
		"large numbers":          {int64(1<<53 + 1), int64(1 << 53), false},
		"DateTimes":              {when, when.In(time.FixedZone("x", 3600)), true},
		"NodeIds":                {ua.NewTwoByteNodeID(5), ua.NewNumericNodeID(0, 5), true},
		"ExpandedNodeIds":        {ua.NewExpandedNodeID(node, "", 0), node, true},
		"other ExpandedNodeIds":  {ua.NewExpandedNodeID(node, "urn:x", 0), node, false},
		"LocalizedTexts":         {ua.NewLocalizedText("x"), &ua.LocalizedText{EncodingMask: 3, Text: "x"}, true},
		"LocalizedTexts of two":  {ua.NewLocalizedTextWithLocale("x", "en"), ua.NewLocalizedText("x"), false},
		"arrays":                 {[]int32{1, 2}, []int64{1, 2}, true},
		"other arrays":           {[]int32{1, 2}, []int32{1, 3}, false},
		"longer arrays":          {[]int32{1, 2}, []int32{1}, false},
		"null and empty array":   {[]int32(nil), []int32{}, true},
		"ByteStrings":            {[]byte(nil), []byte{}, true},
		"arrays of NodeIds":      {[]*ua.NodeID{nil}, []*ua.NodeID{nil}, true},
		"arrays of DateTimes":    {[]time.Time{when}, []time.Time{when}, true},
		"null ExpandedNodeIds":   {[]*ua.ExpandedNodeID{nil}, []*ua.ExpandedNodeID{nil}, true},
		"null LocalizedTexts":    {[]*ua.LocalizedText{nil}, []*ua.LocalizedText{ua.NewLocalizedText("")}, false},
		"Booleans":               {true, "true", true},
		"no conversion":          {node, true, false},
		"types of array element": {[]*ua.Variant{ua.MustVariant(when)}, []*ua.Variant{ua.MustVariant(int32(1))}, false},
	} {
		t.Run(name, func(t *testing.T) {
			eq, ok := variantEquals(ua.MustVariant(tc.a), ua.MustVariant(tc.b))
			require.True(t, ok)
			require.Equal(t, tc.eq, eq)
		})
	}
	require.False(t, equalValues(when, int32(1)))
	require.False(t, equalValues(node, int32(1)))

	for name, tc := range map[string]struct {
		a, b    any
		c       int
		ordered tvl
	}{
		"signed":      {int8(-1), int16(1), -1, tvlTrue},
		"unsigned":    {uint8(3), uint16(1), 1, tvlTrue},
		"precise":     {int64(1<<53 + 1), int64(1 << 53), 1, tvlTrue},
		"floating":    {float32(1), float64(1), 0, tvlTrue},
		"NaN":         {math.NaN(), float64(1), 0, tvlFalse},
		"and NaN":     {float64(1), math.NaN(), 0, tvlFalse},
		"DateTimes":   {when, when.Add(time.Second), -1, tvlTrue},
		"texts":       {"a", "b", -1, tvlTrue},
		"StatusCodes": {ua.StatusOK, ua.StatusBad, 0, tvlNull},
		"NodeIds":     {node, node, 0, tvlNull},
		"null":        {nil, int32(1), 0, tvlNull},
		"null Guid":   {(*ua.GUID)(nil), (*ua.GUID)(nil), 0, tvlNull},
		"none":        {node, true, 0, tvlFalse},
	} {
		t.Run("order "+name, func(t *testing.T) {
			c, ordered := variantOrder(ua.MustVariant(tc.a), ua.MustVariant(tc.b))
			require.Equal(t, tc.ordered, ordered)
			require.Equal(t, tc.c, c)
		})
	}
	// Between and IsNull with such operands.
	nan := lit(ua.MustVariant(math.NaN()))
	require.Equal(t, tvlFalse, evalRoot(t, cfe(ua.FilterOperatorGreaterThan, nan, i32(1))))
	require.Equal(t, tvlFalse, evalRoot(t, cfe(ua.FilterOperatorBetween, i32(1), nan, i32(3))))
	require.Equal(t, tvlTrue, evalRoot(t, cfe(ua.FilterOperatorIsNull, lit(ua.MustVariant([]int32(nil))))))
	require.Equal(t, tvlFalse, evalRoot(t, cfe(ua.FilterOperatorIsNull, lit(ua.MustVariant([]int32{})))))
	// Cast to a subtype of a type of Table 121, and to what is no DataType.
	duration, objects := lit(ua.MustVariant(ua.NewNumericNodeID(0, 290))), lit(ua.MustVariant(ua.NewNumericNodeID(0, 85)))
	v, _ := evalWithStatus(newTestServer(), anonNode(), cfe(ua.FilterOperatorCast, i32(1), duration))
	require.Equal(t, float64(1), v.Value())
	v, _ = evalWithStatus(newTestServer(), anonNode(), cfe(ua.FilterOperatorCast, i32(1), objects))
	require.Nil(t, v)
	// "resolves to FALSE if no operand can be resolved to a string".
	require.Equal(t, tvlFalse, evalRoot(t, cfe(ua.FilterOperatorLike, lit(ua.MustVariant(when)), str("%"))))
}

// FuzzCastVariant converts a decoded Variant to every type: the literals of a
// filter are those of a Client.
func FuzzCastVariant(f *testing.F) {
	for _, v := range []any{"svr=1;nsu=urn:x;i=1", []string{"1", "true"}, [][]int32{{1}, {2}}, float64(1e300), []byte("0123456789abcdef"), ua.NewNumericNodeID(1, 2)} {
		b, err := ua.MustVariant(v).Encode()
		require.NoError(f, err)
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		v := &ua.Variant{}
		if _, err := v.Decode(b); err != nil || isNullVariant(v) {
			return
		}
		for _, to := range conversionTargets {
			out := castVariant(v, to)
			if out == nil {
				continue
			}
			if out.Type() != to || out.IsArray() != v.IsArray() {
				t.Fatalf("%v of %v is %v", to, v, out)
			}
			_, _ = variantEquals(v, out)
			_, _ = variantOrder(out, v)
		}
	})
}
