// SPDX-License-Identifier: MIT

package ua

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

// These flags define which fields of a DataValue are set.
// Bits are or'ed together if multiple fields are set.
const (
	DataValueValue             = 0x1
	DataValueStatusCode        = 0x2
	DataValueSourceTimestamp   = 0x4
	DataValueServerTimestamp   = 0x8
	DataValueSourcePicoseconds = 0x10
	DataValueServerPicoseconds = 0x20
)

// DataValue is always preceded by a mask that indicates which fields are present in the stream.
//
// Specification: Part 6, 5.2.2.17.
type DataValue struct {
	EncodingMask      byte
	Value             *Variant
	Status            StatusCode
	SourceTimestamp   time.Time
	SourcePicoseconds uint16
	ServerTimestamp   time.Time
	ServerPicoseconds uint16
}

func (d *DataValue) Decode(b []byte) (int, error) { return decodeAll(d, b) }

func (d *DataValue) reset() { *d = DataValue{} }

func (d *DataValue) decodeDepth(b []byte, depth int, left *int) (int, error) {
	return decodeNested(d, b, depth, left)
}

func (d *DataValue) readBinary(b *Buffer) { d.readInto(b, new(Variant)) }

// readNewDataValue sets p to a DataValue that is allocated together with its
// Variant, and reads it.
func readNewDataValue(b *Buffer, p **DataValue) {
	x := new(struct {
		d DataValue
		v Variant
	})
	*p = &x.d
	x.d.readInto(b, &x.v)
}

// readInto is readBinary with v as the Value of d.
func (d *DataValue) readInto(b *Buffer, v *Variant) {
	size := dataValueMemory
	if b.Len() > 0 && b.buf[b.pos]&DataValueValue == 0 {
		size += variantMemory // the null Value, which is not decoded
	}
	if !b.enter(size) {
		return
	}
	d.readFields(b, v)
	b.leave()
}

func (d *DataValue) readFields(b *Buffer, v *Variant) {
	d.EncodingMask = b.ReadUint8()
	d.Value = v
	if d.Has(DataValueValue) {
		readValue(b, v)
	}
	if d.Has(DataValueStatusCode) {
		d.Status = StatusCode(b.ReadUint32())
	}
	if d.Has(DataValueSourceTimestamp) {
		d.SourceTimestamp = b.ReadTime()
	}
	if d.Has(DataValueSourcePicoseconds) {
		d.SourcePicoseconds = b.ReadUint16()
	}
	if d.Has(DataValueServerTimestamp) {
		d.ServerTimestamp = b.ReadTime()
	}
	if d.Has(DataValueServerPicoseconds) {
		d.ServerPicoseconds = b.ReadUint16()
	}
	// "The decoder shall treat values greater than or equal to 10 000 as the
	// value '9999'" (Part 6 §5.2.2.17).
	d.SourcePicoseconds = min(d.SourcePicoseconds, maxPicoseconds)
	d.ServerPicoseconds = min(d.ServerPicoseconds, maxPicoseconds)
	d.dropPicoseconds()
}

// hasPicoseconds reports whether the timestamp t, which the mask has if set,
// has Picoseconds: "The Picoseconds shall be set to 0 when the DateTime value is
// DateTime.MinValue or DateTime.MaxValue" (Part 6 §5.1.4), and "If the source
// timestamp is missing the Picoseconds are ignored" (§5.2.2.17).
func hasPicoseconds(set bool, t time.Time) bool {
	return set && !isNullDateTime(t) && t.Before(dateTimeLimit)
}

func (d *DataValue) hasSourcePicoseconds() bool {
	return d.Has(DataValueSourcePicoseconds) && hasPicoseconds(d.Has(DataValueSourceTimestamp), d.SourceTimestamp)
}

func (d *DataValue) hasServerPicoseconds() bool {
	return d.Has(DataValueServerPicoseconds) && hasPicoseconds(d.Has(DataValueServerTimestamp), d.ServerTimestamp)
}

// dropPicoseconds sets the Picoseconds of a decoded DataValue to 0 that do not
// count (hasPicoseconds).
func (d *DataValue) dropPicoseconds() {
	if !d.hasSourcePicoseconds() {
		d.SourcePicoseconds = 0
		d.EncodingMask &^= DataValueSourcePicoseconds
	}
	if !d.hasServerPicoseconds() {
		d.ServerPicoseconds = 0
		d.EncodingMask &^= DataValueServerPicoseconds
	}
}

// maxPicoseconds is the largest number of 10 ps intervals of a timestamp, whose
// resolution is 100 ns (Part 6 §5.2.2.17).
const maxPicoseconds = 9999

// binaryMask is the encoding mask of the binary encoding. A bit is "False if
// the Value is Null", "if the StatusCode is Good" and "if the SourceTimestamp
// is DateTime.MinValue" (Part 6 §5.2.2.17 Table 27), whatever the mask.
// Picoseconds that are 0 by §5.1.4 are not present.
func (d *DataValue) binaryMask() byte {
	mask := d.EncodingMask
	if isNullVariant(d.Value) {
		mask &^= DataValueValue
	}
	if d.Status == StatusOK {
		mask &^= DataValueStatusCode
	}
	if isNullDateTime(d.SourceTimestamp) {
		mask &^= DataValueSourceTimestamp
	}
	if isNullDateTime(d.ServerTimestamp) {
		mask &^= DataValueServerTimestamp
	}
	if !d.hasSourcePicoseconds() {
		mask &^= DataValueSourcePicoseconds
	}
	if !d.hasServerPicoseconds() {
		mask &^= DataValueServerPicoseconds
	}
	return mask
}

func (d *DataValue) Encode() ([]byte, error) { return d.encodeDepth(0) }

func (d *DataValue) encodeDepth(depth int) ([]byte, error) { return encodeNested(d, depth) }

func (d *DataValue) appendBinary(b []byte, depth int) ([]byte, error) {
	depth, err := nested(depth)
	if err != nil {
		return b, err
	}
	if d == nil {
		// A nil pointer is the empty DataValue: no field is present.
		return append(b, 0), nil
	}
	mask := d.binaryMask()
	b = append(b, mask)
	if mask&DataValueValue != 0 {
		if b, err = d.Value.appendBinary(b, depth); err != nil {
			return b, err
		}
	}
	if mask&DataValueStatusCode != 0 {
		b = appendUint32(b, uint32(d.Status))
	}
	if mask&DataValueSourceTimestamp != 0 {
		b = appendTime(b, d.SourceTimestamp)
	}
	if mask&DataValueSourcePicoseconds != 0 {
		b = appendUint16(b, min(d.SourcePicoseconds, maxPicoseconds))
	}
	if mask&DataValueServerTimestamp != 0 {
		b = appendTime(b, d.ServerTimestamp)
	}
	if mask&DataValueServerPicoseconds != 0 {
		b = appendUint16(b, min(d.ServerPicoseconds, maxPicoseconds))
	}
	return b, nil
}

func (d *DataValue) Has(mask byte) bool {
	return d.EncodingMask&mask == mask
}

func (d *DataValue) UpdateMask() {
	d.EncodingMask = 0
	if d.Value != nil {
		d.EncodingMask |= DataValueValue
	}
	if d.Status != 0 {
		d.EncodingMask |= DataValueStatusCode
	}
	if !d.SourceTimestamp.IsZero() {
		d.EncodingMask |= DataValueSourceTimestamp
	}
	if !d.ServerTimestamp.IsZero() {
		d.EncodingMask |= DataValueServerTimestamp
	}
	if d.SourcePicoseconds > 0 {
		d.EncodingMask |= DataValueSourcePicoseconds
	}
	if d.ServerPicoseconds > 0 {
		d.EncodingMask |= DataValueServerPicoseconds
	}
}

// GUID represents GUID in binary stream. It is a 16-byte globally unique identifier.
//
// Specification: Part 6, 5.1.3.
type GUID struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 []byte
}

// NewGUID creates a new GUID.
// Input should be GUID string of 16 hexadecimal characters like 1111AAAA-22BB-33CC-44DD-55EE77FF9900.
// Dash can be omitted, and alphabets are not case-sensitive.
func NewGUID(guid string) *GUID {
	h := strings.ReplaceAll(guid, "-", "")
	b, err := hex.DecodeString(h)
	if err != nil {
		return nil
	}
	if len(b) != 16 {
		return nil
	}

	return &GUID{
		Data1: binary.BigEndian.Uint32(b[:4]),
		Data2: binary.BigEndian.Uint16(b[4:6]),
		Data3: binary.BigEndian.Uint16(b[6:8]),
		Data4: b[8:16],
	}
}

func (g *GUID) Decode(b []byte) (int, error) { return decodeAll(g, b) }

func (g *GUID) reset() { *g = GUID{} }

func (g *GUID) readBinary(b *Buffer) {
	g.Data1 = b.ReadUint32()
	g.Data2 = b.ReadUint16()
	g.Data3 = b.ReadUint16()
	g.Data4 = bytes.Clone(b.ReadN(8))
}

func (g *GUID) Encode() ([]byte, error) { return g.appendBinary(nil, 0) }

func (g *GUID) appendBinary(b []byte, _ int) ([]byte, error) {
	// A Guid always occupies 16 bytes. A nil pointer or a zero value with a
	// short Data4 is the null Guid and must not shorten the stream.
	var data4 [8]byte
	if g == nil {
		return append(append(b, data4[:]...), data4[:]...), nil
	}
	copy(data4[:], g.Data4)
	b = appendUint32(b, g.Data1)
	b = appendUint16(b, g.Data2)
	b = appendUint16(b, g.Data3)
	return append(b, data4[:]...), nil
}

// String returns GUID in human-readable string.
func (g *GUID) String() string {
	return fmt.Sprintf("%0*X-%0*X-%0*X-%0*X-%0*X",
		8,
		g.Data1,
		4,
		g.Data2,
		4,
		g.Data3,
		4,
		g.Data4[:2],
		12,
		g.Data4[2:],
	)
}

// These flags define which fields of a LocalizedText are set.
// Bits are or'ed together if multiple fields are set.
const (
	LocalizedTextLocale = 0x1
	LocalizedTextText   = 0x2
)

// LocalizedText represents a LocalizedText.
// A LocalizedText structure contains two fields that could be missing.
// For that reason, the encoding uses a bit mask to indicate which fields
// are actually present in the encoded form.
//
// Specification: Part 6, 5.2.2.14.
type LocalizedText struct {
	EncodingMask uint8
	Locale       string
	Text         string
}

// String implements fmt.Stringer. Returns the text; if locale is set, returns "locale: text".
func (l *LocalizedText) String() string {
	if l == nil {
		return ""
	}
	if l.Locale != "" {
		return l.Locale + ": " + l.Text
	}
	return l.Text
}

// NewLocalizedText creates a new localized text without a locale.
func NewLocalizedText(text string) *LocalizedText {
	return NewLocalizedTextWithLocale(text, "")
}

// NewLocalizedTextWithLocale creates a new localized text with a locale.
func NewLocalizedTextWithLocale(text, locale string) *LocalizedText {
	l := &LocalizedText{Text: text, Locale: locale}
	if text != "" {
		l.EncodingMask |= LocalizedTextText
	}
	if locale != "" {
		l.EncodingMask |= LocalizedTextLocale
	}
	return l
}

func (l *LocalizedText) Decode(b []byte) (int, error) { return decodeAll(l, b) }

func (l *LocalizedText) reset() { *l = LocalizedText{} }

func (l *LocalizedText) readBinary(b *Buffer) {
	l.EncodingMask = b.ReadUint8()
	l.Locale = ""
	l.Text = ""
	if l.Has(LocalizedTextLocale) {
		l.Locale = b.ReadString()
	}
	if l.Has(LocalizedTextText) {
		l.Text = b.ReadString()
	}
}

func (l *LocalizedText) Encode() ([]byte, error) { return l.appendBinary(nil, 0) }

func (l *LocalizedText) appendBinary(b []byte, _ int) ([]byte, error) {
	if l == nil {
		// A nil pointer is the null LocalizedText: an encoding mask with
		// neither locale nor text. Structures routinely leave optional
		// LocalizedText fields unset (e.g. DisplayName/Description in
		// NodeAttributes or Argument), which must not crash the encoder.
		return append(b, 0), nil
	}
	b = append(b, l.EncodingMask)
	var err error
	if l.Has(LocalizedTextLocale) {
		if b, err = appendString(b, l.Locale); err != nil {
			return b, err
		}
	}
	if l.Has(LocalizedTextText) {
		return appendString(b, l.Text)
	}
	return b, nil
}

func (l *LocalizedText) Has(mask byte) bool {
	return l.EncodingMask&mask == mask
}

func (l *LocalizedText) UpdateMask() {
	l.EncodingMask = 0
	if l.Locale != "" {
		l.EncodingMask |= LocalizedTextLocale
	}
	if l.Text != "" {
		l.EncodingMask |= LocalizedTextText
	}
}

type XMLElement string

func (x *XMLElement) Encode() ([]byte, error) { return x.appendBinary(nil, 0) }

func (x *XMLElement) appendBinary(b []byte, _ int) ([]byte, error) {
	if x == nil {
		// The null XmlElement (Part 6 §5.1.2 Table 1).
		return appendUint32(b, null), nil
	}
	return appendString(b, string(*x))
}

func (x *XMLElement) Decode(b []byte) (int, error) { return decodeAll(x, b) }

func (x *XMLElement) reset() { *x = "" }

func (x *XMLElement) readBinary(b *Buffer) { *x = XMLElement(b.ReadString()) }
