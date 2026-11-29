// SPDX-License-Identifier: MIT

package ua

// keepForeign is the bit of Buffer.depth that [Buffer.KeepForeignTypes] sets.
// It is far above [MaxBinaryNestingDepth] and goes with the depth to the
// values nested in those that are read.
const keepForeign = 1 << 30

// KeepForeignTypes makes the values read from b with [Buffer.ReadStruct] keep
// the body of an ExtensionObject in RawBody when its TypeID is of another
// namespace than that of OPC UA, whether or not a type is registered for it.
// It is for values with the NamespaceIndexes of another application, such as
// those of a PubSub message (OPC 10000-14 §6.2.3.2.2): an index says which
// type it is only once it is mapped. [ExtensionObject.DecodeForeign] then
// decodes the body.
func (b *Buffer) KeepForeignTypes() { b.depth |= keepForeign }

// foreign reports whether id is of another namespace than that of OPC UA.
func (e *ExpandedNodeID) foreign() bool {
	n := e.localID()
	return n == nil || n.ns != 0
}

// DecodeForeign decodes the RawBody of an ExtensionObject read from a Buffer
// with [Buffer.KeepForeignTypes], by the type registered for its TypeID, which
// the caller has mapped to the NamespaceIndexes of this application. Objects of
// other namespaces in the body keep theirs. It does nothing for an object
// that is decoded, or whose type is not registered.
func (e *ExtensionObject) DecodeForeign() error {
	if e.Value != nil || e.RawBody == nil || e.EncodingMask != ExtensionObjectBinary || e.TypeID == nil {
		return nil
	}
	v := eotypes.New(e.TypeID.localID())
	if v == nil {
		return nil
	}
	body := NewBuffer(e.RawBody)
	body.KeepForeignTypes()
	body.ReadStruct(v)
	switch {
	case body.Error() == nil:
		e.Value, e.RawBody = v, nil
	case len(e.RawBody) > 0:
		return body.Error()
	}
	return nil
}
