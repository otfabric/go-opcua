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

func (d *DiagnosticInfo) Decode(b []byte) (int, error) {
	return d.decodeDepth(b, 0, decodeBudget(len(b)))
}

func (d *DiagnosticInfo) decodeDepth(b []byte, depth int, left *int) (int, error) {
	buf, err := decodeBuffer(b, depth, left, diagnosticInfoMemory)
	if err != nil {
		return 0, err
	}
	d.EncodingMask = buf.ReadUint8()
	if d.Has(DiagnosticInfoSymbolicID) {
		d.SymbolicID = buf.ReadInt32()
	}
	if d.Has(DiagnosticInfoNamespaceURI) {
		d.NamespaceURI = buf.ReadInt32()
	}
	if d.Has(DiagnosticInfoLocale) {
		d.Locale = buf.ReadInt32()
	}
	if d.Has(DiagnosticInfoLocalizedText) {
		d.LocalizedText = buf.ReadInt32()
	}
	if d.Has(DiagnosticInfoAdditionalInfo) {
		d.AdditionalInfo = buf.ReadString()
	}
	if d.Has(DiagnosticInfoInnerStatusCode) {
		d.InnerStatusCode = StatusCode(buf.ReadUint32())
	}
	if d.Has(DiagnosticInfoInnerDiagnosticInfo) {
		d.InnerDiagnosticInfo = new(DiagnosticInfo)
		buf.ReadStruct(d.InnerDiagnosticInfo)
	}
	return buf.Pos(), buf.Error()
}

func (d *DiagnosticInfo) Encode() ([]byte, error) {
	return d.encodeDepth(0)
}

func (d *DiagnosticInfo) encodeDepth(depth int) ([]byte, error) {
	buf, err := nestedBuffer(nil, depth)
	if err != nil {
		return nil, err
	}
	if d == nil {
		// A nil pointer is the empty DiagnosticInfo: no field is present.
		_ = buf.WriteByte(0)
		return buf.Bytes(), buf.Error()
	}
	_ = buf.WriteByte(d.EncodingMask)
	if d.Has(DiagnosticInfoSymbolicID) {
		buf.WriteInt32(d.SymbolicID)
	}
	if d.Has(DiagnosticInfoNamespaceURI) {
		buf.WriteInt32(d.NamespaceURI)
	}
	if d.Has(DiagnosticInfoLocale) {
		buf.WriteInt32(d.Locale)
	}
	if d.Has(DiagnosticInfoLocalizedText) {
		buf.WriteInt32(d.LocalizedText)
	}
	if d.Has(DiagnosticInfoAdditionalInfo) {
		buf.WriteString(d.AdditionalInfo)
	}
	if d.Has(DiagnosticInfoInnerStatusCode) {
		buf.WriteUint32(uint32(d.InnerStatusCode))
	}
	if d.Has(DiagnosticInfoInnerDiagnosticInfo) {
		buf.WriteStruct(d.InnerDiagnosticInfo)
	}
	return buf.Bytes(), buf.Error()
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
