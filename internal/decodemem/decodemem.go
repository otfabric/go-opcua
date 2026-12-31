// SPDX-License-Identifier: MIT

// Package decodemem estimates the memory a UA Binary message takes once it is
// decoded, for the admission of messages that are not decoded yet.
package decodemem

import "math"

const (
	// factor is how many bytes of memory the decoder takes for each byte of
	// nearly every message: an array of DataValues without fields takes about
	// 165.
	factor = 256

	// budgetFactor and budgetBase are the bound of the decoder
	// (ua.DecodeServiceMemory), which counts the message as well.
	budgetFactor = 16 + 1
	budgetBase   = 16 << 20
)

// Bound returns about how many bytes of memory a message of n bytes takes at
// most once it is decoded. Few messages take more: an array with many
// dimensions, structures without fields.
func Bound(n int) int {
	return int(min(factor*int64(n), budgetFactor*int64(n)+budgetBase, math.MaxInt))
}
