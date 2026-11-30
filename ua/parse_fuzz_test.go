// SPDX-License-Identifier: MIT

package ua

import "testing"

// FuzzParseExpandedNodeID: what parses has a text that parses to the same
// node.
func FuzzParseExpandedNodeID(f *testing.F) {
	for _, s := range []string{"", "i=85", "ns=2;s=a;b", "nsu=urn:a;i=1", "nsu=urn:a%3Bb;s=x", "ns=65536;i=1", "ns=1;g=72962B91-FA75-4AE6-8D28-B404DC7DAF63", "ns=1;b=AQID", "s=", "ns=-1;i=1", "s=a;b", "ns=0;a;b", "a;b"} {
		f.Add(s)
	}
	ns := []string{"http://opcfoundation.org/UA/", "urn:a", "urn:a;b"}
	f.Fuzz(func(t *testing.T, s string) {
		n, err := ParseExpandedNodeID(s, ns)
		if err != nil {
			return
		}
		again, err := ParseNodeID(n.NodeID.String())
		if err != nil {
			t.Fatalf("%q: %q does not parse: %v", s, n.NodeID.String(), err)
		}
		if !again.Equal(n.NodeID) {
			t.Fatalf("%q: %v became %v", s, n.NodeID, again)
		}
	})
}

// FuzzParseVariant: no input panics, and what parses has the type asked for.
func FuzzParseVariant(f *testing.F) {
	for id, s := range map[TypeID]string{
		TypeIDBoolean: "true", TypeIDSByte: "-128", TypeIDUint64: "18446744073709551615", TypeIDFloat: "NaN",
		TypeIDDateTime: "2026-11-30T12:00:00Z", TypeIDGUID: "72962B91-FA75-4AE6-8D28-B404DC7DAF63",
		TypeIDByteString: "AQID", TypeIDNodeID: "ns=2;s=a", TypeIDString: "a", TypeIDStatusCode: "0",
	} {
		f.Add(s, byte(id))
	}
	f.Fuzz(func(t *testing.T, s string, id byte) {
		v, err := ParseVariant(s, TypeID(id))
		if err == nil && v.Type() != TypeID(id) {
			t.Fatalf("%q as %v is a %v", s, TypeID(id), v.Type())
		}
	})
}
