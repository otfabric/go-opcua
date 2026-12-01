// SPDX-License-Identifier: MIT

package ua

import (
	"fmt"
	"reflect"
	"sync"
)

// An element of an array takes one byte of the UA Binary encoding or more, and
// a hundred times as much memory once it is decoded: a null Variant, a
// DataValue without fields. What a message may make its receiver allocate is
// therefore bounded by its length: budgetUnit bytes for each of its bytes and
// maxDynamicFields more. It is counted for the elements of arrays and for the
// values that may nest. The limit is one of this library; a message beyond it
// is StatusBadEncodingLimitsExceeded.

// budgetUnit is the memory, in bytes, that counts as one. A field of a
// Structure decoded with its definition counts as one as well.
const budgetUnit = 16

// emptyElementMemory is what an element without a binary encoding counts for:
// those of a short message are no more than the largest array of a Variant.
const emptyElementMemory = 256

// decodeBudget returns the budget for an input of n bytes.
func decodeBudget(n int) *int {
	left := maxDynamicFields + n
	return &left
}

// takeMemory counts n values of size bytes.
func takeMemory(left *int, n, size int) error {
	units := (int64(n)*int64(size) + budgetUnit - 1) / budgetUnit
	if int64(*left) < units {
		*left = 0
		return fmt.Errorf("ua: binary: too many values for the length of the input: %w", StatusBadEncodingLimitsExceeded)
	}
	*left -= int(units)
	return nil
}

// decodeBuffer is the nestedBuffer of a decoder, whose value takes size bytes.
func decodeBuffer(b []byte, depth int, left *int, size int) (*Buffer, error) {
	buf, err := nestedBuffer(b, depth)
	if err != nil {
		return nil, err
	}
	buf.left = left
	return buf, takeMemory(left, 1, size)
}

// budget returns the budget of the values that are read from b.
func (b *Buffer) budget() *int {
	if b.left == nil {
		b.left = decodeBudget(len(b.buf))
	}
	return b.left
}

// splitMemory is the memory of a slice that split makes to hold another one,
// with the reflect.Value of it.
var splitMemory = 2 * int(reflect.TypeFor[[]any]().Size())

// splitSlices returns the number of the slices that split makes of an array of n
// elements, without those of the elements themselves.
func splitSlices(dims []int32, n int) int {
	slices, outer := int64(0), int64(1)
	for _, d := range dims[:min(max(len(dims)-1, 0), maxVariantArrayDimensions)] {
		outer *= int64(d)
		if d < 1 || outer > int64(n) {
			break // not the dimensions of the array
		}
		slices += outer
	}
	return int(slices)
}

var (
	depthDecoderType = reflect.TypeFor[depthDecoder]()

	variantMemory        = int(reflect.TypeFor[Variant]().Size())
	dataValueMemory      = int(reflect.TypeFor[DataValue]().Size())
	diagnosticInfoMemory = int(reflect.TypeFor[DiagnosticInfo]().Size())
	// An ExtensionObject is counted with its TypeID.
	extensionObjectMemory = int(reflect.TypeFor[ExtensionObject]().Size()) +
		int(reflect.TypeFor[ExpandedNodeID]().Size()) + int(reflect.TypeFor[NodeID]().Size())

	decodedSizes sync.Map // reflect.Type -> int
)

// decodedSize returns the memory of a value of type t that the binary decoder
// allocates whatever the input: with the structures it points to, but without
// the values that count themselves when they are decoded (depthDecoder).
func decodedSize(t reflect.Type) int {
	if n, ok := decodedSizes.Load(t); ok {
		return n.(int)
	}
	n := walkDecodedSize(t, map[reflect.Type]struct{}{})
	decodedSizes.Store(t, n)
	return n
}

func walkDecodedSize(t reflect.Type, visiting map[reflect.Type]struct{}) int {
	n := int(t.Size())
	if t.Kind() == reflect.Pointer {
		if t.Implements(depthDecoderType) {
			return n
		}
		t = t.Elem()
		n += int(t.Size())
	}
	switch _, seen := visiting[t]; {
	case t == reflect.TypeFor[ExpandedNodeID]():
		return n + int(reflect.TypeFor[NodeID]().Size())
	case seen || t.Kind() != reflect.Struct || t == timeType || reflect.PointerTo(t).Implements(binaryDecoder):
		return n
	}
	visiting[t] = struct{}{}
	defer delete(visiting, t)
	for i := range t.NumField() {
		f := t.Field(i).Type
		n += walkDecodedSize(f, visiting) - int(f.Size()) // the field itself is in t
	}
	return n
}
