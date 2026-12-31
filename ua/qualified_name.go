// SPDX-License-Identifier: MIT

package ua

import "fmt"

// QualifiedName contains a qualified name. It is, for example, used as BrowseName.
// The name part of the QualifiedName is restricted to 512 characters.
//
// Specification: Part 3, 8.3.
type QualifiedName struct {
	NamespaceIndex uint16
	Name           string
}

// String implements fmt.Stringer. Returns the name only when namespace is 0, otherwise "ns:name".
func (q *QualifiedName) String() string {
	if q == nil {
		return ""
	}
	if q.NamespaceIndex == 0 {
		return q.Name
	}
	return fmt.Sprintf("%d:%s", q.NamespaceIndex, q.Name)
}

func (q *QualifiedName) Encode() ([]byte, error) { return q.appendBinary(nil, 0) }

func (q *QualifiedName) appendBinary(b []byte, _ int) ([]byte, error) {
	if q == nil {
		// OPC UA null QualifiedName: namespace 0, string length -1 (absent).
		// Must emit fixed layout so struct field offsets are preserved.
		return appendUint32(appendUint16(b, 0), null), nil
	}
	return appendString(appendUint16(b, q.NamespaceIndex), q.Name)
}

func (q *QualifiedName) Decode(b []byte) (int, error) { return decodeAll(q, b) }

func (q *QualifiedName) reset() { *q = QualifiedName{} }

func (q *QualifiedName) readBinary(b *Buffer) {
	q.NamespaceIndex = b.ReadUint16()
	q.Name = b.ReadString()
}
