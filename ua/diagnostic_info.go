// SPDX-License-Identifier: MIT

package ua

// These flags define which fields of a DiagnosticInfo are set.
// Bits are or'ed together if multiple fields are set.
const (
	DiagnosticInfoSymbolicID          = 0x1
	DiagnosticInfoNamespaceURI        = 0x2
	DiagnosticInfoLocalizedText       = 0x4
	DiagnosticInfoLocale              = 0x8
	DiagnosticInfoAdditionalInfo      = 0x10
	DiagnosticInfoInnerStatusCode     = 0x20
	DiagnosticInfoInnerDiagnosticInfo = 0x40
)

// DiagnosticInfo represents the DiagnosticInfo.
//
// Specification: Part 4, 7.12.
type DiagnosticInfo struct {
	EncodingMask        uint8
	SymbolicID          int32
	NamespaceURI        int32
	Locale              int32
	LocalizedText       int32
	AdditionalInfo      string
	InnerStatusCode     StatusCode
	InnerDiagnosticInfo *DiagnosticInfo
}

func (d *DiagnosticInfo) Decode(b []byte) (int, error) { return decodeAll(d, b) }

func (d *DiagnosticInfo) reset() { *d = DiagnosticInfo{} }

func (d *DiagnosticInfo) decodeDepth(b []byte, depth int, left *int) (int, error) {
	return decodeNested(d, b, depth, left)
}

func (d *DiagnosticInfo) readBinary(b *Buffer) {
	if !b.enter(diagnosticInfoMemory) {
		return
	}
	d.readFields(b)
	b.leave()
}

func (d *DiagnosticInfo) readFields(b *Buffer) {
	d.EncodingMask = b.ReadUint8()
	if d.EncodingMask == 0 {
		return
	}
	if d.Has(DiagnosticInfoSymbolicID) {
		d.SymbolicID = b.ReadInt32()
	}
	if d.Has(DiagnosticInfoNamespaceURI) {
		d.NamespaceURI = b.ReadInt32()
	}
	if d.Has(DiagnosticInfoLocale) {
		d.Locale = b.ReadInt32()
	}
	if d.Has(DiagnosticInfoLocalizedText) {
		d.LocalizedText = b.ReadInt32()
	}
	if d.Has(DiagnosticInfoAdditionalInfo) {
		d.AdditionalInfo = b.ReadString()
	}
	if d.Has(DiagnosticInfoInnerStatusCode) {
		d.InnerStatusCode = StatusCode(b.ReadUint32())
	}
	if d.Has(DiagnosticInfoInnerDiagnosticInfo) {
		d.InnerDiagnosticInfo = new(DiagnosticInfo)
		readValue(b, d.InnerDiagnosticInfo)
	}
}

func (d *DiagnosticInfo) Encode() ([]byte, error) { return d.encodeDepth(0) }

func (d *DiagnosticInfo) encodeDepth(depth int) ([]byte, error) { return encodeNested(d, depth) }

func (d *DiagnosticInfo) appendBinary(b []byte, depth int) ([]byte, error) {
	depth, err := nested(depth)
	if err != nil {
		return b, err
	}
	if d == nil {
		// A nil pointer is the empty DiagnosticInfo: no field is present.
		return append(b, 0), nil
	}
	b = append(b, d.EncodingMask)
	if d.Has(DiagnosticInfoSymbolicID) {
		b = appendUint32(b, uint32(d.SymbolicID))
	}
	if d.Has(DiagnosticInfoNamespaceURI) {
		b = appendUint32(b, uint32(d.NamespaceURI))
	}
	if d.Has(DiagnosticInfoLocale) {
		b = appendUint32(b, uint32(d.Locale))
	}
	if d.Has(DiagnosticInfoLocalizedText) {
		b = appendUint32(b, uint32(d.LocalizedText))
	}
	if d.Has(DiagnosticInfoAdditionalInfo) {
		if b, err = appendString(b, d.AdditionalInfo); err != nil {
			return b, err
		}
	}
	if d.Has(DiagnosticInfoInnerStatusCode) {
		b = appendUint32(b, uint32(d.InnerStatusCode))
	}
	if d.Has(DiagnosticInfoInnerDiagnosticInfo) {
		return d.InnerDiagnosticInfo.appendBinary(b, depth)
	}
	return b, nil
}

func (d *DiagnosticInfo) Has(mask byte) bool {
	return d.EncodingMask&mask == mask
}

// UpdateMask sets the EncodingMask from the members. "An index of -1 indicates
// that there is no value for the string" (Part 6 §5.2.2.12) clears the bit of
// an index, any other sets it. The index 0 is the first string of the
// string table and also the zero value of a member nobody has set: its bit
// stays as it is, so set it in the EncodingMask for a value built by hand.
func (d *DiagnosticInfo) UpdateMask() {
	mask := d.EncodingMask
	d.EncodingMask = 0
	for _, m := range []struct {
		index int32
		bit   uint8
	}{
		{d.SymbolicID, DiagnosticInfoSymbolicID},
		{d.NamespaceURI, DiagnosticInfoNamespaceURI},
		{d.Locale, DiagnosticInfoLocale},
		{d.LocalizedText, DiagnosticInfoLocalizedText},
	} {
		if m.index != -1 && (m.index != 0 || mask&m.bit != 0) {
			d.EncodingMask |= m.bit
		}
	}
	if d.AdditionalInfo != "" {
		d.EncodingMask |= DiagnosticInfoAdditionalInfo
	}
	if d.InnerStatusCode != 0 {
		d.EncodingMask |= DiagnosticInfoInnerStatusCode
	}
	if d.InnerDiagnosticInfo != nil {
		d.EncodingMask |= DiagnosticInfoInnerDiagnosticInfo
	}
}
