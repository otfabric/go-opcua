// SPDX-License-Identifier: MIT

package server

import (
	"cmp"
	"encoding/hex"
	"fmt"
	"math"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/otfabric/go-opcua/ua"
)

// The conversions of the operands of a ContentFilter (Part 4 §7.7.3).

// conversionTargets are the columns of Table 121.
var conversionTargets = []ua.TypeID{
	ua.TypeIDBoolean, ua.TypeIDByte, ua.TypeIDByteString, ua.TypeIDDateTime, ua.TypeIDDouble,
	ua.TypeIDExpandedNodeID, ua.TypeIDFloat, ua.TypeIDGUID, ua.TypeIDInt16, ua.TypeIDInt32,
	ua.TypeIDInt64, ua.TypeIDNodeID, ua.TypeIDSByte, ua.TypeIDStatusCode, ua.TypeIDString,
	ua.TypeIDLocalizedText, ua.TypeIDQualifiedName, ua.TypeIDUint16, ua.TypeIDUint32, ua.TypeIDUint64,
	ua.TypeIDXMLElement,
}

// conversions are the rows of Table 121: I is an implicit conversion, E an
// explicit one, which the Cast operator makes, X none. The ByteString to String
// conversion, X in the table, is an explicit one: the text of the clause defines
// it.
var conversions = map[ua.TypeID]string{
	ua.TypeIDBoolean:        "-IXXIXIXIIIXIXEXXIIIX",
	ua.TypeIDByte:           "E-XXIXIXIIIXIXEXXIIIX",
	ua.TypeIDByteString:     "XX-XXXXEXXXXXXEXXXXXX",
	ua.TypeIDDateTime:       "XXX-XXXXXXXXXXEXXXXXX",
	ua.TypeIDDouble:         "EEXX-XEXEEEXEXEXXEEEX",
	ua.TypeIDExpandedNodeID: "XXXXX-XXXXXEXXIXXXXXX",
	ua.TypeIDFloat:          "EEXXIX-XEEEXEXEXXEEEX",
	ua.TypeIDGUID:           "XXEXXXX-XXXXXXEXXXXXX",
	ua.TypeIDInt16:          "EEXXIXIX-IIXEXEXXEIIX",
	ua.TypeIDInt32:          "EEXXIXIXE-IXEEEXXEEIX",
	ua.TypeIDInt64:          "EEXXIXIXEE-XEEEXXEEEX",
	ua.TypeIDNodeID:         "XXXXXIXXXXX-XXIXXXXXX",
	ua.TypeIDSByte:          "EEXXIXIXIIIX-XEXXIIIX",
	ua.TypeIDStatusCode:     "XXXXXXXXXEEXX-XXXEEEX",
	ua.TypeIDString:         "IIXEIEIIIIIEIX-EEIIIX",
	ua.TypeIDLocalizedText:  "XXXXXXXXXXXXXXI-XXXXX",
	ua.TypeIDQualifiedName:  "XXXXXXXXXXXXXXII-XXXX",
	ua.TypeIDUint16:         "EEXXIXIXIIIXEIEXX-IIX",
	ua.TypeIDUint32:         "EEXXIXIXEIIXEEEXXE-IX",
	ua.TypeIDUint64:         "EEXXIXIXEEIXEEEXXEE-X",
}

// conversion returns the conversion of Table 121 from a type to another.
func conversion(from, to ua.TypeID) byte {
	row, col := conversions[from], slices.Index(conversionTargets, to)
	if row == "" || col < 0 {
		return 'X'
	}
	return row[col]
}

// precedence is Table 122: of two types "the first data type in the list (top
// down) has the most precedence".
var precedence = []ua.TypeID{
	ua.TypeIDDouble, ua.TypeIDFloat, ua.TypeIDInt64, ua.TypeIDUint64, ua.TypeIDInt32, ua.TypeIDUint32,
	ua.TypeIDStatusCode, ua.TypeIDInt16, ua.TypeIDUint16, ua.TypeIDSByte, ua.TypeIDByte, ua.TypeIDBoolean,
	ua.TypeIDGUID, ua.TypeIDString, ua.TypeIDExpandedNodeID, ua.TypeIDNodeID, ua.TypeIDLocalizedText,
	ua.TypeIDQualifiedName,
}

// scalarTypes are the Go types of the types that are converted to.
var scalarTypes = map[ua.TypeID]reflect.Type{
	ua.TypeIDBoolean:        reflect.TypeFor[bool](),
	ua.TypeIDSByte:          reflect.TypeFor[int8](),
	ua.TypeIDByte:           reflect.TypeFor[uint8](),
	ua.TypeIDInt16:          reflect.TypeFor[int16](),
	ua.TypeIDUint16:         reflect.TypeFor[uint16](),
	ua.TypeIDInt32:          reflect.TypeFor[int32](),
	ua.TypeIDUint32:         reflect.TypeFor[uint32](),
	ua.TypeIDInt64:          reflect.TypeFor[int64](),
	ua.TypeIDUint64:         reflect.TypeFor[uint64](),
	ua.TypeIDFloat:          reflect.TypeFor[float32](),
	ua.TypeIDDouble:         reflect.TypeFor[float64](),
	ua.TypeIDString:         reflect.TypeFor[string](),
	ua.TypeIDDateTime:       reflect.TypeFor[time.Time](),
	ua.TypeIDGUID:           reflect.TypeFor[*ua.GUID](),
	ua.TypeIDByteString:     reflect.TypeFor[[]byte](),
	ua.TypeIDNodeID:         reflect.TypeFor[*ua.NodeID](),
	ua.TypeIDExpandedNodeID: reflect.TypeFor[*ua.ExpandedNodeID](),
	ua.TypeIDStatusCode:     reflect.TypeFor[ua.StatusCode](),
	ua.TypeIDQualifiedName:  reflect.TypeFor[*ua.QualifiedName](),
	ua.TypeIDLocalizedText:  reflect.TypeFor[*ua.LocalizedText](),
}

// isNullVariant reports whether v is a null value.
func isNullVariant(v *ua.Variant) bool {
	if v == nil || v.Value() == nil {
		return true
	}
	rv := reflect.ValueOf(v.Value())
	return rv.Kind() == reflect.Pointer && rv.IsNil()
}

// castVariant converts v to the type to with the conversions of Table 121, nil
// if there is none or "any error in conversion".
func castVariant(v *ua.Variant, to ua.TypeID) *ua.Variant {
	if v.Type() == to {
		return v
	}
	if conversion(v.Type(), to) == 'X' {
		return nil
	}
	dims := 0
	if v.IsArray() {
		dims = max(1, len(v.ArrayDimensions()))
	}
	out, ok := convertValue(reflect.ValueOf(v.Value()), to, dims)
	if !ok {
		return nil
	}
	return ua.MustVariant(out.Interface())
}

// convertValue converts a value with dims dimensions: "Arrays of a source type
// can be converted to arrays of the target type by converting each element. A
// conversion error for any element causes the entire conversion to fail".
func convertValue(v reflect.Value, to ua.TypeID, dims int) (reflect.Value, bool) {
	if dims == 0 {
		x := convertScalar(v.Interface(), to)
		return reflect.ValueOf(x), x != nil
	}
	if v.Kind() != reflect.Slice {
		return reflect.Value{}, false
	}
	t := reflect.SliceOf(scalarTypes[to])
	if to == ua.TypeIDByte {
		t = reflect.TypeFor[ua.ByteArray]()
	}
	for range dims - 1 {
		t = reflect.SliceOf(t)
	}
	out := reflect.MakeSlice(t, v.Len(), v.Len())
	for i := range v.Len() {
		e, ok := convertValue(v.Index(i), to, dims-1)
		if !ok {
			return reflect.Value{}, false
		}
		out.Index(i).Set(e)
	}
	return out, true
}

// convertScalar converts x to the type to, which Table 121 has a conversion to,
// and is nil if that fails.
func convertScalar(x any, to ua.TypeID) any {
	if rv := reflect.ValueOf(x); rv.Kind() == reflect.Pointer && rv.IsNil() {
		return nil
	}
	var out any
	var ok bool
	switch to {
	case ua.TypeIDBoolean:
		out, ok = toBoolean(x)
	case ua.TypeIDString:
		out, ok = toText(x)
	case ua.TypeIDDateTime:
		out, ok = parsed(time.Parse(time.RFC3339Nano, x.(string)))
	case ua.TypeIDGUID:
		out, ok = toGUID(x)
	case ua.TypeIDByteString:
		out, ok = parsed(x.(*ua.GUID).Encode())
	case ua.TypeIDNodeID:
		out, ok = toNodeID(x)
	case ua.TypeIDExpandedNodeID:
		out, ok = toExpandedNodeID(x)
	case ua.TypeIDLocalizedText:
		var s string
		s, ok = toText(x)
		out = ua.NewLocalizedText(s)
	case ua.TypeIDQualifiedName:
		out, ok = &ua.QualifiedName{Name: x.(string)}, true
	case ua.TypeIDStatusCode:
		out, ok = toStatusCode(x)
	default:
		out, ok = toNumber(x, to)
	}
	if !ok {
		return nil
	}
	return out
}

// parsed is v unless it could not be parsed.
func parsed[T any](v T, err error) (T, bool) { return v, err == nil }

// toBoolean converts: "Non zero numeric values are converted to true Boolean
// values. ... String values containing "true", "false", "1" or "0" can be
// converted to Boolean values. ... Strings are case-insensitive".
func toBoolean(x any) (bool, bool) {
	if s, ok := x.(string); ok {
		switch strings.ToLower(s) {
		case "true", "1":
			return true, true
		case "false", "0":
			return false, true
		}
		return false, false
	}
	return !reflect.ValueOf(x).IsZero(), true
}

// toNumber converts to a type of number, with "rounded by adding 0.5 and
// truncating" for a floating point value, and fails for "a value that is outside
// the range of the target type".
func toNumber(x any, to ua.TypeID) (any, bool) {
	out := reflect.New(scalarTypes[to]).Elem()
	var ok bool
	switch v := x.(type) {
	case bool:
		// "'1' when true and '0' when false".
		i := int64(0)
		if v {
			i = 1
		}
		ok = setInt(out, i)
	case string:
		ok = setText(out, v)
	case ua.StatusCode:
		switch to {
		case ua.TypeIDUint16:
			// "Only the top 16-bits ... are copied".
			return uint16(v >> 16), true
		case ua.TypeIDInt32:
			// "by copying the bits".
			return int32(uint32(v)), true
		default:
			ok = setUint(out, uint64(v))
		}
	default:
		switch rv := reflect.ValueOf(x); {
		case rv.CanInt():
			ok = setInt(out, rv.Int())
		case rv.CanUint():
			ok = setUint(out, rv.Uint())
		default:
			ok = setFloat(out, rv.Float())
		}
	}
	return out.Interface(), ok
}

// setInt sets the number out to i.
func setInt(out reflect.Value, i int64) bool {
	switch {
	case out.CanInt():
		out.SetInt(i)
		return !out.OverflowInt(i)
	case out.CanUint():
		if i < 0 {
			// "Converting a negative value to an unsigned type causes a
			// conversion error".
			return false
		}
		return setUint(out, uint64(i))
	}
	out.SetFloat(float64(i))
	return true
}

// setUint sets the number out to u.
func setUint(out reflect.Value, u uint64) bool {
	switch {
	case out.CanUint():
		out.SetUint(u)
		return !out.OverflowUint(u)
	case out.CanInt():
		return u <= math.MaxInt64 && setInt(out, int64(u))
	}
	out.SetFloat(float64(u))
	return true
}

// setFloat sets the number out to f.
func setFloat(out reflect.Value, f float64) bool {
	if out.CanFloat() {
		out.SetFloat(f)
		return !out.OverflowFloat(f)
	}
	switch r := math.Trunc(f + 0.5); {
	case f < 0 && out.CanUint():
		return false
	case r >= -1<<63 && r < 1<<63:
		return setInt(out, int64(r))
	case r >= 1<<63 && r < 1<<64:
		return setUint(out, uint64(r))
	}
	return false
}

// setText sets the number out to that of a text.
func setText(out reflect.Value, s string) bool {
	bits := out.Type().Bits()
	switch {
	case out.CanInt():
		i, err := strconv.ParseInt(s, 10, bits)
		out.SetInt(i)
		return err == nil
	case out.CanUint():
		u, err := strconv.ParseUint(s, 10, bits)
		out.SetUint(u)
		return err == nil
	}
	f, err := strconv.ParseFloat(s, bits)
	out.SetFloat(f)
	return err == nil
}

// toStatusCode converts to a StatusCode: "by copying the bits", of an UInt16 to
// the top 16 bits.
func toStatusCode(x any) (ua.StatusCode, bool) {
	switch v := x.(type) {
	case uint16:
		return ua.StatusCode(uint32(v) << 16), true
	case int32:
		return ua.StatusCode(uint32(v)), true
	}
	n, ok := toNumber(x, ua.TypeIDUint32)
	return ua.StatusCode(n.(uint32)), ok
}

// toText converts to a String.
func toText(x any) (string, bool) {
	switch v := x.(type) {
	case string:
		return v, true
	case bool:
		n, _ := toNumber(v, ua.TypeIDByte)
		return fmt.Sprint(n), true
	case float32:
		return strconv.FormatFloat(float64(v), 'g', -1, 32), true
	case float64:
		return strconv.FormatFloat(v, 'g', -1, 64), true
	case []byte:
		// "formatting the bytes as a sequence of hexadecimal digits".
		return strings.ToUpper(hex.EncodeToString(v)), true
	case time.Time:
		return v.UTC().Format(time.RFC3339Nano), true
	case *ua.GUID:
		return guidText(v)
	case *ua.NodeID:
		return v.String(), true
	case *ua.ExpandedNodeID:
		return expandedText(v)
	case *ua.LocalizedText:
		// "by dropping the Locale".
		return v.Text, true
	case *ua.QualifiedName:
		// "by dropping the NamespaceIndex".
		return v.Name, true
	}
	return fmt.Sprint(x), true
}

// guidText is the text of a Guid (Part 6 §5.1.3).
func guidText(g *ua.GUID) (string, bool) {
	if len(g.Data4) != 8 {
		return "", false
	}
	return g.String(), true
}

// expandedText is the text of an ExpandedNodeId (Part 6 §5.1.12).
func expandedText(e *ua.ExpandedNodeID) (string, bool) {
	if e.NodeID == nil {
		return "", false
	}
	var b strings.Builder
	if e.ServerIndex != 0 {
		fmt.Fprintf(&b, "svr=%d;", e.ServerIndex)
	}
	n := e.NodeID.String()
	if e.NamespaceURI != "" {
		b.WriteString("nsu=" + uriEscaper.Replace(e.NamespaceURI) + ";")
		if _, id, ok := strings.Cut(n, ";"); ok && strings.HasPrefix(n, "ns=") {
			n = id
		}
	}
	return b.String() + n, true
}

var (
	uriEscaper   = strings.NewReplacer("%", "%25", ";", "%3B")
	uriUnescaper = strings.NewReplacer("%25", "%", "%3B", ";", "%3b", ";")
)

// toNodeID converts to a NodeId: an ExpandedNodeId of this server, or a text.
func toNodeID(x any) (*ua.NodeID, bool) {
	s, ok := x.(string)
	if !ok {
		e := x.(*ua.ExpandedNodeID)
		return e.NodeID, e.NodeID != nil && e.ServerIndex == 0 && e.NamespaceURI == ""
	}
	// ParseNodeID reads anything without a type prefix as a String NodeId.
	id := s
	if strings.HasPrefix(s, "ns=") {
		_, id, _ = strings.Cut(s, ";")
	}
	if len(id) < 2 || id[1] != '=' {
		return nil, false
	}
	return parsed(ua.ParseNodeID(s))
}

// toExpandedNodeID converts to an ExpandedNodeId: a NodeId, or a text.
func toExpandedNodeID(x any) (*ua.ExpandedNodeID, bool) {
	s, ok := x.(string)
	if !ok {
		return ua.NewExpandedNodeID(x.(*ua.NodeID), "", 0), true
	}
	var server uint64
	if rest, found := strings.CutPrefix(s, "svr="); found {
		index, id, _ := strings.Cut(rest, ";")
		var err error
		if server, err = strconv.ParseUint(index, 10, 32); err != nil {
			return nil, false
		}
		s = id
	}
	var uri string
	if rest, found := strings.CutPrefix(s, "nsu="); found {
		uri, s, _ = strings.Cut(rest, ";")
		uri = uriUnescaper.Replace(uri)
	}
	n, ok := toNodeID(s)
	if !ok {
		return nil, false
	}
	return ua.NewExpandedNodeID(n, uri, uint32(server)), true
}

// toGUID converts to a Guid: a ByteString of 16 bytes, or a text.
func toGUID(x any) (*ua.GUID, bool) {
	if s, ok := x.(string); ok {
		g := ua.NewGUID(s)
		return g, g != nil
	}
	b := x.([]byte)
	g := &ua.GUID{}
	_, err := g.Decode(b)
	return g, err == nil && len(b) == 16
}

// commonOperands returns two operands that are not null converted to a common
// type, and false "if no implicit conversion is available and the operands are
// of different types" or it fails.
func commonOperands(a, b *ua.Variant) (*ua.Variant, *ua.Variant, bool) {
	if a.IsArray() != b.IsArray() {
		// "Arrays of length 1 can be implicitly converted to a scalar value
		// of the same type."
		a, b = onlyElement(a), onlyElement(b)
		if a == nil || b == nil {
			return nil, nil, false
		}
	}
	if a.Type() == b.Type() {
		return a, b, true
	}
	ra, rb := slices.Index(precedence, a.Type()), slices.Index(precedence, b.Type())
	if ra < 0 || rb < 0 {
		return nil, nil, false
	}
	if ra < rb {
		b = implicitCast(b, a.Type())
	} else {
		a = implicitCast(a, b.Type())
	}
	return a, b, a != nil && b != nil
}

// implicitCast is castVariant with the implicit conversions only.
func implicitCast(v *ua.Variant, to ua.TypeID) *ua.Variant {
	if v.Type() != to && conversion(v.Type(), to) != 'I' {
		return nil
	}
	return castVariant(v, to)
}

// onlyElement is the element of an array of length 1, and v if it is a scalar.
func onlyElement(v *ua.Variant) *ua.Variant {
	if !v.IsArray() {
		return v
	}
	rv := reflect.ValueOf(v.Value())
	if rv.Kind() != reflect.Slice || rv.Len() != 1 || len(v.ArrayDimensions()) > 1 {
		return nil
	}
	e, err := ua.NewVariant(rv.Index(0).Interface())
	if err != nil || isNullVariant(e) {
		return nil
	}
	return e
}

// equalValues reports whether two values of one type are equal: "a Server shall
// treat null and empty arrays of the same DataType as equal. This also applies
// to Strings and ByteStrings".
func equalValues(x, y any) bool {
	switch a := x.(type) {
	case time.Time:
		b, ok := y.(time.Time)
		return ok && a.Equal(b)
	case *ua.NodeID:
		b, ok := y.(*ua.NodeID)
		return ok && a.Equal(b)
	case *ua.ExpandedNodeID, *ua.LocalizedText:
		return reflect.TypeOf(x) == reflect.TypeOf(y) && sameText(x) == sameText(y)
	}
	a, b := reflect.ValueOf(x), reflect.ValueOf(y)
	if a.Kind() != reflect.Slice || b.Kind() != reflect.Slice {
		return reflect.DeepEqual(x, y)
	}
	if a.Len() != b.Len() {
		return false
	}
	for i := range a.Len() {
		if !equalValues(a.Index(i).Interface(), b.Index(i).Interface()) {
			return false
		}
	}
	return true
}

// sameText is what makes two ExpandedNodeIds or LocalizedTexts the same value:
// not how they are encoded.
func sameText(x any) string {
	switch v := x.(type) {
	case *ua.ExpandedNodeID:
		if v != nil {
			s, _ := expandedText(v)
			return s
		}
	case *ua.LocalizedText:
		if v != nil {
			return strconv.Quote(v.Locale) + v.Text
		}
	}
	return "\x00"
}

// orderValues compares two values of one type that is ordered: "Byte, Int16,
// Int32, Int64, SByte, UInt16, UInt32, UInt64, Float, Double and DateTime", and
// String, which this server orders as well. It is NULL for other types, and
// FALSE for NaN, which nothing is smaller or larger than.
func orderValues(x, y any) (int, tvl) {
	switch a := x.(type) {
	case time.Time:
		return a.Compare(y.(time.Time)), tvlTrue
	case string:
		return strings.Compare(a, y.(string)), tvlTrue
	case ua.StatusCode:
		return 0, tvlNull
	}
	switch a, b := reflect.ValueOf(x), reflect.ValueOf(y); {
	case a.CanInt():
		return cmp.Compare(a.Int(), b.Int()), tvlTrue
	case a.CanUint():
		return cmp.Compare(a.Uint(), b.Uint()), tvlTrue
	case a.CanFloat():
		if math.IsNaN(a.Float()) || math.IsNaN(b.Float()) {
			return 0, tvlFalse
		}
		return cmp.Compare(a.Float(), b.Float()), tvlTrue
	}
	return 0, tvlNull
}
