// SPDX-License-Identifier: MIT

// Package dynlimit lets the client decode the ExtensionObjects of one response
// with the limits of one: package ua sets its variables.
package dynlimit

var (
	// Fields is how many fields of Structures may be decoded beyond the bytes
	// of the input.
	Fields int
	// Decode is (*ua.DynamicTypes).DecodeExtensionObject with left, what is
	// left of the Fields of earlier ones.
	Decode func(types, eo any, left *int) error
)
