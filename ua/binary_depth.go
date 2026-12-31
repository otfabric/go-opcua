// SPDX-License-Identifier: MIT

package ua

import "fmt"

// MaxBinaryNestingDepth bounds how deeply Variant, DataValue,
// DiagnosticInfo and ExtensionObject values may be nested inside each other
// in the UA Binary encoding. Each of these types counts as one level,
// whatever the path between them (a Variant holding a DataValue holding a
// Variant is three levels). Decoding or encoding a deeper value fails with
// [StatusBadEncodingLimitsExceeded] (OPC UA Part 6 §5.2.2 lets a stack
// enforce encoding limits and report them with that status). The value
// matches [DefaultCodecMaxDepth] of the JSON and XML codecs.
const MaxBinaryNestingDepth = DefaultCodecMaxDepth

// depthDecoder is implemented by the types that may nest; decodeDepth
// decodes with depth enclosing nesting levels already open and left of the
// budget of the message (see decodeBudget).
type depthDecoder interface {
	decodeDepth(b []byte, depth int, left *int) (int, error)
}

// depthEncoder is the encoding counterpart of depthDecoder.
type depthEncoder interface {
	encodeDepth(depth int) ([]byte, error)
}

// nested returns depth with one level more, or an error once
// MaxBinaryNestingDepth is reached. The keepForeign and the traceCodec bit of
// depth stay as they are.
func nested(depth int) (int, error) {
	if depth&^(keepForeign|traceCodec) >= MaxBinaryNestingDepth {
		return depth, fmt.Errorf("ua: binary: nesting exceeds %d levels: %w", MaxBinaryNestingDepth, StatusBadEncodingLimitsExceeded)
	}
	return depth + 1, nil
}

// encodeNested is encodeDepth of x, a value that may nest.
func encodeNested(x binaryAppender, depth int) ([]byte, error) {
	return encoded(func(b []byte) ([]byte, error) { return x.appendBinary(b, depth) })
}

// decodeNested is decodeDepth of x, a value that may nest.
func decodeNested(x binaryReader, b []byte, depth int, left *int) (int, error) {
	buf := Buffer{buf: b, depth: depth, left: left}
	x.readBinary(&buf)
	return buf.pos, buf.err
}

// enter opens one nesting level for a value of size bytes that is read from b.
// When it returns true, the caller ends the level with leave. Nothing between
// the two needs a defer: a Buffer that was left by a panic is not used again.
func (b *Buffer) enter(size int) bool {
	if b.err != nil {
		return false
	}
	depth, err := nested(b.depth)
	if err == nil {
		err = takeMemory(b.budget(), 1, size)
	}
	if err != nil {
		b.err = err
		return false
	}
	b.depth = depth
	return true
}

func (b *Buffer) leave() { b.depth-- }

// decodeAll is Decode of x, a value of a message of its own.
func decodeAll(x binaryReader, b []byte) (int, error) {
	return decodeNested(x, b, 0, nil)
}

// readValue reads x, a value in the one that is read from b: when it fails, b
// stays before it.
func readValue(b *Buffer, x binaryReader) {
	if b.err != nil {
		return
	}
	pos := b.pos
	if x.readBinary(b); b.err != nil {
		b.pos = pos
	}
}
