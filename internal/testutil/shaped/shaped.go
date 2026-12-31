// SPDX-License-Identifier: MIT

// Package shaped makes values for tests that take much more memory than their
// encoding lets expect.
package shaped

import (
	"encoding/binary"

	"github.com/otfabric/go-opcua/ua"
)

// Booleans returns a Boolean array of n elements with 32 dimensions, n, 1, 1
// and so on (Part 6 §5.2.2.16): each dimension but the last takes n slices.
func Booleans(n int) *ua.Variant {
	const dimensions = 32
	b := []byte{byte(ua.TypeIDBoolean) | ua.VariantArrayValues | ua.VariantArrayDimensions}
	b = binary.LittleEndian.AppendUint32(b, uint32(n))
	b = append(b, make([]byte, n)...)
	b = binary.LittleEndian.AppendUint32(b, dimensions)
	b = binary.LittleEndian.AppendUint32(b, uint32(n))
	for range dimensions - 1 {
		b = binary.LittleEndian.AppendUint32(b, 1)
	}
	v := new(ua.Variant)
	if _, err := v.Decode(b); err != nil {
		panic(err)
	}
	return v
}
