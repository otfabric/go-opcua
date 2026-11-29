// SPDX-License-Identifier: MIT

package ua

import (
	"reflect"
	"strconv"
	"strings"
	"time"
)

// NumericRange is a one-dimensional inclusive index range ("i" or "i:j").
type NumericRange struct {
	Start int // inclusive
	End   int // inclusive
}

// ParseNumericRange parses a one-dimensional NumericRange string.
// Returns StatusBadIndexRangeInvalid for malformed input or multi-dim forms.
func ParseNumericRange(s string) (NumericRange, error) {
	ranges, err := ParseNumericRanges(s)
	if err != nil {
		return NumericRange{}, err
	}
	if len(ranges) != 1 {
		return NumericRange{}, StatusBadIndexRangeInvalid
	}
	return ranges[0], nil
}

// ParseNumericRanges parses a NumericRange that may contain multiple
// comma-separated dimensions ("i:j,k:l"). The first integer of a range "shall
// always have a lower value than the second", and "no other characters,
// including white-space characters, are permitted" (Part 4 §7.27).
func ParseNumericRanges(s string) ([]NumericRange, error) {
	parts := strings.Split(s, ",")
	out := make([]NumericRange, 0, len(parts))
	for _, p := range parts {
		r, err := parseOneRange(p)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

func parseOneRange(s string) (NumericRange, error) {
	first, second, isRange := strings.Cut(s, ":")
	start, ok := parseIndex(first)
	if !ok {
		return NumericRange{}, StatusBadIndexRangeInvalid
	}
	if !isRange {
		return NumericRange{Start: start, End: start}, nil
	}
	end, ok := parseIndex(second)
	if !ok || start >= end {
		return NumericRange{}, StatusBadIndexRangeInvalid
	}
	return NumericRange{Start: start, End: end}, nil
}

// parseIndex parses an index, which is digits only.
func parseIndex(s string) (int, bool) {
	if strings.Trim(s, "0123456789") != "" {
		return 0, false
	}
	i, err := strconv.Atoi(s)
	return i, err == nil
}

// Len returns the number of elements in the range (inclusive).
func (r NumericRange) Len() int {
	return r.End - r.Start + 1
}

// SliceVariantRead returns a new Variant containing the IndexRange subset of v:
// the elements of an array or of a rectangular matrix (nested Go slices), the
// bytes of a ByteString or the characters of a String. "Arrays of ByteString
// and String values are treated as two dimensional arrays where the final
// index specifies the substring range" (Part 4 §7.27); the whole values are
// selected without it. "Bad_IndexRangeInvalid is only used for invalid syntax"
// there, anything else that selects nothing is Bad_IndexRangeNoData.
func SliceVariantRead(v *Variant, rangeStr string) (*Variant, StatusCode) {
	ranges, err := ParseNumericRanges(rangeStr)
	if err != nil {
		return nil, StatusBadIndexRangeInvalid
	}
	if v == nil || v.Value() == nil {
		return nil, StatusBadIndexRangeNoData
	}

	dims := arrayDims(v)
	ranges, substring := splitSubstring(v, dims, ranges)
	if len(ranges) != len(dims) {
		return nil, StatusBadIndexRangeNoData
	}
	out, sc := v, StatusOK
	switch len(dims) {
	case 0:
	case 1:
		out, sc = slice1D(v, ranges[0])
	default:
		out, sc = sliceMatrix(v, dims, ranges)
	}
	if sc != StatusOK || substring == nil {
		return out, sc
	}
	text, found := substrings(reflect.ValueOf(out.Value()), *substring)
	if !found {
		return nil, StatusBadIndexRangeNoData
	}
	return MustVariant(text.Interface()), StatusOK
}

// splitSubstring returns the ranges of the dimensions of v and the final one
// of a String or a ByteString, nil if there is none (Part 4 §7.27).
func splitSubstring(v *Variant, dims []int, ranges []NumericRange) ([]NumericRange, *NumericRange) {
	if t := v.Type(); len(ranges) != len(dims)+1 || t != TypeIDString && t != TypeIDByteString {
		return ranges, nil
	}
	return ranges[:len(dims)], &ranges[len(dims)]
}

// substrings returns the part r of the String or the ByteString v, or of each
// one of the array v: "For any element in the array where the lower and upper
// bound ... are out of bounds, the Server shall return a null or empty value",
// and Bad_IndexRangeNoData if none has the lower bound (Part 4 §7.27, Table
// 166), which the second result tells.
func substrings(v reflect.Value, r NumericRange) (reflect.Value, bool) {
	out := reflect.New(v.Type()).Elem()
	switch {
	case v.Kind() == reflect.String:
		// A String is a "Unicode character string" (Part 3 §8.31).
		text := []rune(v.String())
		if r.Start >= len(text) {
			return out, false
		}
		out.SetString(string(text[r.Start : min(r.End, len(text)-1)+1]))
		return out, true
	case isByteString(v):
		if r.Start >= v.Len() {
			return out, false
		}
		out.SetBytes(append([]byte(nil), v.Bytes()[r.Start:min(r.End, v.Len()-1)+1]...))
		return out, true
	}
	out.Set(reflect.MakeSlice(v.Type(), v.Len(), v.Len()))
	found := false
	for i := range v.Len() {
		part, ok := substrings(v.Index(i), r)
		out.Index(i).Set(part)
		found = found || ok
	}
	return out, found
}

// isByteString reports whether v is a ByteString and not an array: an array of
// Byte is a ByteArray.
func isByteString(v reflect.Value) bool {
	return v.IsValid() && v.Type() == reflect.TypeFor[[]byte]()
}

func slice1D(v *Variant, r NumericRange) (*Variant, StatusCode) {
	rv := reflect.ValueOf(v.Value())
	if rv.Kind() != reflect.Slice {
		return nil, StatusBadIndexRangeInvalid
	}
	n := rv.Len()
	if n == 0 || r.Start >= n {
		return nil, StatusBadIndexRangeNoData
	}
	end := r.End
	if end >= n {
		end = n - 1
	}
	if end < r.Start {
		return nil, StatusBadIndexRangeNoData
	}
	sliced := rv.Slice(r.Start, end+1).Interface()
	out, err := NewVariant(sliced)
	if err != nil {
		return nil, StatusBadIndexRangeInvalid
	}
	return out, StatusOK
}

// arrayDims returns the length of each dimension of v, none of a scalar.
func arrayDims(v *Variant) []int {
	if d := v.ArrayDimensions(); len(d) > 0 {
		out := make([]int, len(d))
		for i, x := range d {
			out[i] = int(x)
		}
		return out
	}
	if !v.IsArray() {
		return nil
	}
	return []int{reflect.ValueOf(v.Value()).Len()}
}

func flattenMatrix(v *Variant, dims []int) (reflect.Value, error) {
	rv := reflect.ValueOf(v.Value())
	// Already flat 1D with ArrayDimensions set.
	if rv.Kind() == reflect.Slice && (len(dims) == 1 || !isNestedSlice(rv)) {
		return rv, nil
	}
	elemType, ok := leafElemType(rv)
	if !ok {
		return reflect.Value{}, StatusBadIndexRangeInvalid
	}
	total := 1
	for _, d := range dims {
		total *= d
	}
	flat := reflect.MakeSlice(reflect.SliceOf(elemType), 0, total)
	var walk func(reflect.Value) StatusCode
	walk = func(x reflect.Value) StatusCode {
		if x.Kind() == reflect.Interface {
			x = reflect.ValueOf(x.Interface())
		}
		if x.Kind() != reflect.Slice || isByteString(x) {
			flat = reflect.Append(flat, x)
			return StatusOK
		}
		for i := 0; i < x.Len(); i++ {
			if sc := walk(x.Index(i)); sc != StatusOK {
				return sc
			}
		}
		return StatusOK
	}
	if sc := walk(rv); sc != StatusOK {
		return reflect.Value{}, sc
	}
	if flat.Len() != total {
		return reflect.Value{}, StatusBadIndexRangeInvalid
	}
	return flat, nil
}

// isNestedSlice reports whether the elements of the slice rv are slices, not
// values.
func isNestedSlice(rv reflect.Value) bool {
	return rv.Kind() == reflect.Slice && rv.Len() > 0 && rv.Index(0).Kind() == reflect.Slice && !isByteString(rv.Index(0))
}

// leafElemType returns the type of the values of the slice rv.
func leafElemType(rv reflect.Value) (reflect.Type, bool) {
	if rv.Kind() != reflect.Slice {
		return nil, false
	}
	t := rv.Type().Elem()
	for t.Kind() == reflect.Slice && t != reflect.TypeFor[[]byte]() {
		t = t.Elem()
	}
	return t, true
}

func sliceMatrix(v *Variant, dims []int, ranges []NumericRange) (*Variant, StatusCode) {
	flat, err := flattenMatrix(v, dims)
	if err != nil {
		if sc, ok := err.(StatusCode); ok {
			return nil, sc
		}
		return nil, StatusBadIndexRangeInvalid
	}
	selDims := make([]int, len(ranges))
	for i, r := range ranges {
		if r.Start >= dims[i] {
			return nil, StatusBadIndexRangeNoData
		}
		end := r.End
		if end >= dims[i] {
			end = dims[i] - 1
		}
		if end < r.Start {
			return nil, StatusBadIndexRangeNoData
		}
		selDims[i] = end - r.Start + 1
		ranges[i].End = end
	}

	total := 1
	for _, d := range selDims {
		total *= d
	}
	outFlat := reflect.MakeSlice(flat.Type(), total, total)
	idx := 0
	var fill func(dim int, base int)
	fill = func(dim int, base int) {
		if dim == len(dims) {
			outFlat.Index(idx).Set(flat.Index(base))
			idx++
			return
		}
		stride := 1
		for d := dim + 1; d < len(dims); d++ {
			stride *= dims[d]
		}
		for i := ranges[dim].Start; i <= ranges[dim].End; i++ {
			fill(dim+1, base+i*stride)
		}
	}
	fill(0, 0)

	nested := nestFlat(outFlat, selDims)
	out, err2 := NewVariant(nested)
	if err2 != nil {
		return nil, StatusBadIndexRangeInvalid
	}
	return out, StatusOK
}

func nestFlat(flat reflect.Value, dims []int) interface{} {
	if len(dims) == 1 {
		return flat.Interface()
	}
	// Build nested [][]...T
	elemType := flat.Type().Elem()
	var buildType func([]int) reflect.Type
	buildType = func(d []int) reflect.Type {
		if len(d) == 1 {
			return reflect.SliceOf(elemType)
		}
		return reflect.SliceOf(buildType(d[1:]))
	}
	var build func([]int, int) (reflect.Value, int)
	build = func(d []int, off int) (reflect.Value, int) {
		if len(d) == 1 {
			s := reflect.MakeSlice(reflect.SliceOf(elemType), d[0], d[0])
			for i := 0; i < d[0]; i++ {
				s.Index(i).Set(flat.Index(off + i))
			}
			return s, off + d[0]
		}
		s := reflect.MakeSlice(buildType(d), d[0], d[0])
		for i := 0; i < d[0]; i++ {
			var child reflect.Value
			child, off = build(d[1:], off)
			s.Index(i).Set(child)
		}
		return s, off
	}
	s, _ := build(dims, 0)
	return s.Interface()
}

// MergeVariantWrite merges newVal into current at the given IndexRange and
// returns the updated full array, ByteString or String as a Variant. The parts
// of the Strings and ByteStrings of an array are Bad_WriteNotSupported.
func MergeVariantWrite(current *Variant, rangeStr string, newVal *Variant) (*Variant, StatusCode) {
	ranges, err := ParseNumericRanges(rangeStr)
	if err != nil {
		return nil, StatusBadIndexRangeInvalid
	}
	if current == nil || current.Value() == nil {
		return nil, StatusBadIndexRangeNoData
	}
	if newVal == nil || newVal.Value() == nil {
		return nil, StatusBadTypeMismatch
	}

	dims := arrayDims(current)
	ranges, substring := splitSubstring(current, dims, ranges)
	switch {
	case len(ranges) != len(dims):
		return nil, StatusBadIndexRangeNoData
	case substring != nil && len(dims) > 0:
		// "A Server shall return a Bad_WriteNotSupported error if ...
		// writing of indexRange is not possible" (Part 4 §5.11.4.2).
		return nil, StatusBadWriteNotSupported
	case substring != nil && current.Type() == TypeIDString:
		return mergeString(current, *substring, newVal)
	case substring != nil:
		return mergeBytes(current, *substring, newVal)
	case len(dims) == 1:
		return merge1D(current, ranges[0], newVal)
	}
	return mergeMatrix(current, dims, ranges, newVal)
}

func mergeString(current *Variant, r NumericRange, newVal *Variant) (*Variant, StatusCode) {
	text, _ := current.Value().(string)
	patch, ok := newVal.Value().(string)
	if !ok {
		return nil, StatusBadTypeMismatch
	}
	merged, part := []rune(text), []rune(patch)
	if r.End >= len(merged) {
		return nil, StatusBadIndexRangeNoData
	}
	if len(part) != r.Len() {
		return nil, StatusBadIndexRangeDataMismatch
	}
	copy(merged[r.Start:], part)
	return MustVariant(string(merged)), StatusOK
}

func mergeBytes(current *Variant, r NumericRange, newVal *Variant) (*Variant, StatusCode) {
	bs, ok := current.Value().([]byte)
	if !ok {
		return nil, StatusBadIndexRangeInvalid
	}
	n := len(bs)
	if r.Start >= n || r.End >= n {
		return nil, StatusBadIndexRangeNoData
	}
	want := r.Len()
	var patch []byte
	switch v := newVal.Value().(type) {
	case []byte:
		patch = v
	default:
		return nil, StatusBadTypeMismatch
	}
	if len(patch) != want {
		return nil, StatusBadIndexRangeDataMismatch
	}
	merged := append([]byte(nil), bs...)
	copy(merged[r.Start:r.End+1], patch)
	out, err := NewVariant(merged)
	if err != nil {
		return nil, StatusBadIndexRangeInvalid
	}
	return out, StatusOK
}

func merge1D(current *Variant, r NumericRange, newVal *Variant) (*Variant, StatusCode) {
	curRV := reflect.ValueOf(current.Value())
	if curRV.Kind() != reflect.Slice {
		return nil, StatusBadIndexRangeInvalid
	}
	n := curRV.Len()
	if r.Start >= n || r.End >= n {
		return nil, StatusBadIndexRangeNoData
	}
	wantLen := r.Len()

	newRV := reflect.ValueOf(newVal.Value())
	if !newVal.IsArray() {
		if wantLen != 1 {
			return nil, StatusBadIndexRangeDataMismatch
		}
		if curRV.Type().Elem() != newRV.Type() {
			return nil, StatusBadTypeMismatch
		}
		merged := reflect.MakeSlice(curRV.Type(), n, n)
		reflect.Copy(merged, curRV)
		merged.Index(r.Start).Set(newRV)
		out, err := NewVariant(merged.Interface())
		if err != nil {
			return nil, StatusBadIndexRangeInvalid
		}
		return out, StatusOK
	}
	if newRV.Kind() != reflect.Slice {
		return nil, StatusBadIndexRangeDataMismatch
	}
	if newRV.Len() != wantLen {
		return nil, StatusBadIndexRangeDataMismatch
	}
	if curRV.Type() != newRV.Type() {
		return nil, StatusBadTypeMismatch
	}
	merged := reflect.MakeSlice(curRV.Type(), n, n)
	reflect.Copy(merged, curRV)
	for i := 0; i < wantLen; i++ {
		merged.Index(r.Start + i).Set(newRV.Index(i))
	}
	out, err := NewVariant(merged.Interface())
	if err != nil {
		return nil, StatusBadIndexRangeInvalid
	}
	return out, StatusOK
}

func mergeMatrix(current *Variant, dims []int, ranges []NumericRange, newVal *Variant) (*Variant, StatusCode) {
	flat, err := flattenMatrix(current, dims)
	if err != nil {
		if sc, ok := err.(StatusCode); ok {
			return nil, sc
		}
		return nil, StatusBadIndexRangeInvalid
	}
	selDims := make([]int, len(ranges))
	for i, r := range ranges {
		if r.Start >= dims[i] || r.End >= dims[i] {
			return nil, StatusBadIndexRangeNoData
		}
		selDims[i] = r.Len()
	}
	wantTotal := 1
	for _, d := range selDims {
		wantTotal *= d
	}

	patchFlat, sc := flattenPatch(newVal, selDims, flat.Type().Elem())
	if sc != StatusOK {
		return nil, sc
	}
	if patchFlat.Len() != wantTotal {
		return nil, StatusBadIndexRangeDataMismatch
	}

	merged := reflect.MakeSlice(flat.Type(), flat.Len(), flat.Len())
	reflect.Copy(merged, flat)

	idx := 0
	var apply func(dim int, base int)
	apply = func(dim int, base int) {
		if dim == len(dims) {
			merged.Index(base).Set(patchFlat.Index(idx))
			idx++
			return
		}
		stride := 1
		for d := dim + 1; d < len(dims); d++ {
			stride *= dims[d]
		}
		for i := ranges[dim].Start; i <= ranges[dim].End; i++ {
			apply(dim+1, base+i*stride)
		}
	}
	apply(0, 0)

	nested := nestFlat(merged, dims)
	out, err2 := NewVariant(nested)
	if err2 != nil {
		return nil, StatusBadIndexRangeInvalid
	}
	return out, StatusOK
}

func flattenPatch(newVal *Variant, selDims []int, elemType reflect.Type) (reflect.Value, StatusCode) {
	rv := reflect.ValueOf(newVal.Value())
	total := 1
	for _, d := range selDims {
		total *= d
	}
	flat := reflect.MakeSlice(reflect.SliceOf(elemType), 0, total)
	var walk func(reflect.Value) StatusCode
	walk = func(x reflect.Value) StatusCode {
		if x.Kind() == reflect.Interface {
			x = reflect.ValueOf(x.Interface())
		}
		if x.Kind() != reflect.Slice || isByteString(x) {
			if !x.Type().AssignableTo(elemType) {
				return StatusBadTypeMismatch
			}
			flat = reflect.Append(flat, x)
			return StatusOK
		}
		for i := 0; i < x.Len(); i++ {
			if sc := walk(x.Index(i)); sc != StatusOK {
				return sc
			}
		}
		return StatusOK
	}
	if sc := walk(rv); sc != StatusOK {
		return reflect.Value{}, sc
	}
	return flat, StatusOK
}

// ApplyTimestampsToReturn filters timestamp fields on dv according to ts.
// Mutates dv in place. Returns StatusBadTimestampsToReturnInvalid for invalid ts.
func ApplyTimestampsToReturn(dv *DataValue, ts TimestampsToReturn) StatusCode {
	if dv == nil {
		return StatusOK
	}
	now := time.Now().UTC()
	switch ts {
	case TimestampsToReturnSource:
		dv.EncodingMask &^= DataValueServerTimestamp | DataValueServerPicoseconds
		dv.ServerTimestamp = time.Time{}
		dv.ServerPicoseconds = 0
		if !dv.SourceTimestamp.IsZero() {
			dv.EncodingMask |= DataValueSourceTimestamp
		}
	case TimestampsToReturnServer:
		dv.EncodingMask &^= DataValueSourceTimestamp | DataValueSourcePicoseconds
		dv.SourceTimestamp = time.Time{}
		dv.SourcePicoseconds = 0
		if dv.ServerTimestamp.IsZero() {
			dv.ServerTimestamp = now
		}
		dv.EncodingMask |= DataValueServerTimestamp
	case TimestampsToReturnBoth:
		if dv.ServerTimestamp.IsZero() {
			dv.ServerTimestamp = now
		}
		dv.EncodingMask |= DataValueServerTimestamp
		if !dv.SourceTimestamp.IsZero() {
			dv.EncodingMask |= DataValueSourceTimestamp
		}
	case TimestampsToReturnNeither:
		dv.EncodingMask &^= DataValueSourceTimestamp | DataValueServerTimestamp |
			DataValueSourcePicoseconds | DataValueServerPicoseconds
		dv.SourceTimestamp = time.Time{}
		dv.ServerTimestamp = time.Time{}
		dv.SourcePicoseconds = 0
		dv.ServerPicoseconds = 0
	case TimestampsToReturnInvalid:
		return StatusBadTimestampsToReturnInvalid
	default:
		return StatusBadTimestampsToReturnInvalid
	}
	return StatusOK
}
