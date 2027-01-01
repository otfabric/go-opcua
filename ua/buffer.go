// SPDX-License-Identifier: MIT

package ua

import (
	"bytes"
	"encoding/binary"
	"io"
	"math"
	"reflect"
	"time"

	"github.com/otfabric/go-opcua/internal/appcall"
)

const (
	null    = 0xffffffff
	f32qnan = 0xffc00000
	f64qnan = 0xfff8000000000000
)

type Buffer struct {
	buf []byte
	pos int
	err error
	// depth is the number of enclosing Variant, DataValue,
	// DiagnosticInfo and ExtensionObject values while decoding or
	// encoding; see [MaxBinaryNestingDepth].
	depth int
	// left is the budget of the message while decoding; see decodeBudget.
	left *int
	// own is the budget of a message that has none of another one.
	own int
}

func NewBuffer(b []byte) *Buffer {
	return &Buffer{buf: b}
}

func (b *Buffer) Error() error {
	return b.err
}

func (b *Buffer) Bytes() []byte {
	if b.err != nil {
		return nil
	}
	return b.buf[b.pos:]
}

func (b *Buffer) Pos() int {
	return b.pos
}

func (b *Buffer) Len() int {
	return len(b.buf) - b.pos
}

func (b *Buffer) ReadBool() bool {
	return b.ReadUint8() > 0
}

// ReadByte implements io.ByteReader.
func (b *Buffer) ReadByte() (byte, error) {
	if b.err != nil {
		return 0, b.err
	}
	if b.pos >= len(b.buf) {
		b.err = io.ErrUnexpectedEOF
		return 0, b.err
	}
	d := b.buf[b.pos]
	b.pos++
	return d, nil
}

func (b *Buffer) ReadUint8() uint8 {
	v, _ := b.ReadByte()
	return v
}

func (b *Buffer) ReadInt8() int8 {
	return int8(b.ReadUint8())
}

func (b *Buffer) ReadInt16() int16 {
	return int16(b.ReadUint16())
}

func (b *Buffer) ReadUint16() uint16 {
	if b.err != nil {
		return 0
	}
	if len(b.buf)-b.pos < 2 {
		b.err = io.ErrUnexpectedEOF
		return 0
	}
	v := binary.LittleEndian.Uint16(b.buf[b.pos:])
	b.pos += 2
	return v
}

func (b *Buffer) ReadInt32() int32 {
	return int32(b.ReadUint32())
}

func (b *Buffer) ReadUint32() uint32 {
	if b.err != nil {
		return 0
	}
	if len(b.buf)-b.pos < 4 {
		b.err = io.ErrUnexpectedEOF
		return 0
	}
	v := binary.LittleEndian.Uint32(b.buf[b.pos:])
	b.pos += 4
	return v
}

func (b *Buffer) ReadInt64() int64 {
	return int64(b.ReadUint64())
}

func (b *Buffer) ReadUint64() uint64 {
	if b.err != nil {
		return 0
	}
	if len(b.buf)-b.pos < 8 {
		b.err = io.ErrUnexpectedEOF
		return 0
	}
	v := binary.LittleEndian.Uint64(b.buf[b.pos:])
	b.pos += 8
	return v
}

func (b *Buffer) ReadFloat32() float32 {
	bits := b.ReadUint32() // 0 if it fails
	if bits == f32qnan {
		return float32(math.NaN())
	}
	return math.Float32frombits(bits)
}

func (b *Buffer) ReadFloat64() float64 {
	bits := b.ReadUint64() // 0 if it fails
	if bits == f64qnan {
		return math.NaN()
	}
	return math.Float64frombits(bits)
}

func (b *Buffer) ReadString() string {
	// The conversion copies: the string does not share memory with the message.
	return string(b.readByteString())
}

// ReadBytes reads a ByteString. The result is a copy: a value that is kept,
// such as a ByteString NodeId or a written value, does not keep the whole
// message it came in alive.
func (b *Buffer) ReadBytes() []byte {
	return bytes.Clone(b.readByteString())
}

// readByteString reads a ByteString and returns the bytes of the message
// itself, nil for an empty or null value.
func (b *Buffer) readByteString() []byte {
	n := b.ReadUint32()
	if b.err != nil {
		return nil
	}
	if n == 0 || n == null {
		return nil
	}
	d := b.readLen(n)
	if b.err != nil {
		return nil
	}
	return d
}

// readLen reads the n bytes of a value whose length the input declares. The
// length is compared with the bytes that are left as an unsigned 64-bit
// number before it is converted: where int has 32 bits, a length above its
// range has no int value.
func (b *Buffer) readLen(n uint32) []byte {
	if b.err != nil {
		return nil
	}
	if uint64(n) > uint64(b.Len()) {
		b.err = io.ErrUnexpectedEOF
		return nil
	}
	return b.ReadN(int(n))
}

// ReadStruct reads r, a pointer to any value there is an encoding for. When it
// fails, b stays before the value. As with [Decode], nothing of a previous value
// stays in r.
func (b *Buffer) ReadStruct(r interface{}) {
	if b.err != nil {
		return
	}
	depth := b.depth
	b.depth = traceDepth(depth)
	b.readStruct(r)
	b.depth = depth
}

// readStruct is ReadStruct in a value that is read from b.
func (b *Buffer) readStruct(r any) {
	pos := b.pos
	switch x := r.(type) {
	case binaryReader:
		if appcall.Library(r) {
			readUsed(b, x)
		} else {
			b.readDecoder(r)
		}
	case BinaryDecoder:
		b.readDecoder(r)
	default:
		val := reflect.ValueOf(r)
		decoderOf(val.Type())(b, val)
	}
	if b.err != nil {
		b.pos = pos
	}
}

func (b *Buffer) ReadTime() time.Time {
	ts := b.ReadUint64() // 0 if it fails
	// The value is a "64-bit signed integer", and 0 or an earlier time than
	// the null DateTime is the earliest time (Part 6 §5.2.2.5).
	if ts == 0 || ts > math.MaxInt64 {
		return time.Time{}
	}
	// decode time in "100 nanosecond intervals since January 1, 1601" manner.
	// Seconds and nanoseconds are split so that dates outside of the range
	// of an int64 nanosecond count (years 1678..2262) do not overflow.
	ticks := int64(ts)
	return time.Unix(ticks/10_000_000-11644473600, (ticks%10_000_000)*100).UTC()
}

// ReadN reads the next n bytes. A negative n, or more bytes than are left,
// is io.ErrUnexpectedEOF.
func (b *Buffer) ReadN(n int) []byte {
	if b.err != nil {
		return nil
	}
	d := b.buf[b.pos:]
	if n < 0 || n > len(d) {
		b.err = io.ErrUnexpectedEOF
		return nil
	}
	b.pos += n
	return d[:n]
}

func (b *Buffer) WriteBool(v bool) {
	if v {
		b.WriteUint8(1)
	} else {
		b.WriteUint8(0)
	}
}

// WriteByte implements io.ByteWriter.
func (b *Buffer) WriteByte(n byte) error {
	b.buf = append(b.buf, n)
	return nil
}

func (b *Buffer) WriteInt8(n int8) {
	b.buf = append(b.buf, byte(n))
}

func (b *Buffer) WriteUint8(n uint8) {
	b.buf = append(b.buf, byte(n))
}

func (b *Buffer) WriteInt16(n int16) {
	b.WriteUint16(uint16(n))
}

func (b *Buffer) WriteUint16(n uint16) {
	if b.err == nil {
		b.buf = appendUint16(b.buf, n)
	}
}

func (b *Buffer) WriteInt32(n int32) {
	b.WriteUint32(uint32(n))
}

func (b *Buffer) WriteUint32(n uint32) {
	if b.err == nil {
		b.buf = appendUint32(b.buf, n)
	}
}

func (b *Buffer) WriteInt64(n int64) {
	b.WriteUint64(uint64(n))
}

func (b *Buffer) WriteUint64(n uint64) {
	if b.err == nil {
		b.buf = appendUint64(b.buf, n)
	}
}

func (b *Buffer) WriteFloat32(n float32) {
	if b.err == nil {
		b.buf = appendFloat32(b.buf, n)
	}
}

func (b *Buffer) WriteFloat64(n float64) {
	if b.err == nil {
		b.buf = appendFloat64(b.buf, n)
	}
}

func (b *Buffer) WriteString(s string) {
	if b.err == nil {
		b.buf, b.err = appendString(b.buf, s)
	}
}

func (b *Buffer) WriteByteString(d []byte) {
	if b.err == nil {
		b.buf, b.err = appendByteString(b.buf, d)
	}
}

// WriteStruct writes w, any value there is an encoding for.
func (b *Buffer) WriteStruct(w interface{}) {
	if b.err != nil {
		return
	}
	d, err := appendStruct(b.buf, w, traceDepth(b.depth))
	if err != nil {
		b.err = err
		return
	}
	b.buf = d
}

func (b *Buffer) WriteTime(v time.Time) {
	if b.err == nil {
		b.buf = appendTime(b.buf, v)
	}
}

func (b *Buffer) Write(d []byte) {
	if b.err != nil {
		return
	}
	b.buf = append(b.buf, d...)
}
