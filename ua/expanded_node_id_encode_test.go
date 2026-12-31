// SPDX-License-Identifier: MIT

package ua

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
)

// "If the NamespaceUri is present, then the encoder shall encode the
// NamespaceIndex as 0 in the stream when the NodeId portion is encoded"; the
// NamespaceUri is "Not present if null or empty", the ServerIndex "Not present
// if 0" (OPC 10000-6 §5.2.2.10 and Table 21). In JSON the NamespaceUri is in
// the place of the index (§5.4.2.11, §5.1.12).
func TestExpandedNodeIDEncodeNamespaceURI(t *testing.T) {
	const guid = "72962B91-FA75-4AE6-8D28-B404DC7DAF63"
	guidBytes := []byte{0x91, 0x2B, 0x96, 0x72, 0x75, 0xFA, 0xE6, 0x4A, 0x8D, 0x28, 0xB4, 0x04, 0xDC, 0x7D, 0xAF, 0x63}
	for _, tc := range []struct {
		name  string
		id    func() *NodeID
		typ   byte
		index []byte // the encoded NamespaceIndex
		value []byte // the encoded Identifier
		json  string
	}{
		{"TwoByte", func() *NodeID { return NewTwoByteNodeID(7) }, 0, nil, []byte{7}, "i=7"},
		{"FourByte", func() *NodeID { return NewFourByteNodeID(5, 0x1234) }, 1, []byte{5}, []byte{0x34, 0x12}, "i=4660"},
		{"Numeric", func() *NodeID { return NewNumericNodeID(0x0305, 0x10000) }, 2, []byte{5, 3}, []byte{0, 0, 1, 0}, "i=65536"},
		{"String", func() *NodeID { return NewStringNodeID(5, "ab") }, 3, []byte{5, 0}, []byte{2, 0, 0, 0, 'a', 'b'}, "s=ab"},
		{"Guid", func() *NodeID { return NewGUIDNodeID(5, guid) }, 4, []byte{5, 0}, guidBytes, "g=" + guid},
		{"ByteString", func() *NodeID { return NewByteStringNodeID(5, []byte{1, 2}) }, 5, []byte{5, 0}, []byte{2, 0, 0, 0, 1, 2}, "b=AQI="},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stream := func(mask byte, index []byte, tail ...byte) []byte {
				return bytes.Join([][]byte{{mask | tc.typ}, index, tc.value, tail}, nil)
			}
			zero := make([]byte, len(tc.index))
			uri := []byte{5, 0, 0, 0, 'u', 'r', 'n', ':', 'x'}
			flagged := tc.id()
			flagged.SetURIFlag()
			flagged.SetIndexFlag()
			for _, x := range []struct {
				name string
				e    *ExpandedNodeID
				want []byte
			}{
				{"index", NewExpandedNodeID(tc.id(), "", 0), stream(0, tc.index)},
				{"URI", NewExpandedNodeID(tc.id(), "urn:x", 0), stream(0x80, zero, uri...)},
				{"URI and server", NewExpandedNodeID(tc.id(), "urn:x", 2), stream(0xC0, zero, append(bytes.Clone(uri), 2, 0, 0, 0)...)},
				{"server", NewExpandedNodeID(tc.id(), "", 2), stream(0x40, tc.index, 2, 0, 0, 0)},
				{"fields without flags", &ExpandedNodeID{NodeID: tc.id(), NamespaceURI: "urn:x", ServerIndex: 2}, stream(0xC0, zero, append(bytes.Clone(uri), 2, 0, 0, 0)...)},
				{"flags without fields", &ExpandedNodeID{NodeID: flagged}, stream(0, tc.index)},
			} {
				ns, mask := x.e.NodeID.Namespace(), x.e.NodeID.EncodingMask()
				b, err := x.e.Encode()
				require.NoError(t, err, x.name)
				require.Equal(t, x.want, b, x.name)
				require.Equal(t, ns, x.e.NodeID.Namespace(), "%s: the NodeID does not change", x.name)
				require.Equal(t, mask, x.e.NodeID.EncodingMask(), x.name)

				var back ExpandedNodeID
				n, err := back.Decode(b)
				require.NoError(t, err, x.name)
				require.Equal(t, len(b), n, x.name)
				require.Equal(t, x.e.NamespaceURI, back.NamespaceURI, x.name)
				require.Equal(t, x.e.ServerIndex, back.ServerIndex, x.name)
				again, err := back.Encode()
				require.NoError(t, err, x.name)
				require.Equal(t, b, again, x.name)
			}

			e := NewExpandedNodeID(tc.id(), "urn:x", 0)
			j, err := EncodeJSON(e)
			require.NoError(t, err)
			require.True(t, strings.EqualFold(`"nsu=urn:x;`+tc.json+`"`, string(j)), "%s", j)
			j, err = EncodeJSON(e, WithJSONForm(JSONLegacyReversible))
			require.NoError(t, err)
			require.Contains(t, string(j), `"Namespace":"urn:x"`)
		})
	}
	_, err := (&ExpandedNodeID{NodeID: &NodeID{mask: 0x0f}}).Encode()
	require.Error(t, err)
}

// TestExtensionObjectTypeNamespaceURI: the type of an ExtensionObject whose
// TypeId has a NamespaceUri is that of the URI, whatever its NamespaceIndex.
func TestExtensionObjectTypeNamespaceURI(t *testing.T) {
	t.Parallel()
	body := []byte{1, 0, 0, 0}
	for _, tc := range []struct {
		name  string
		uri   string
		index uint16
		srv   uint32
		known bool
	}{
		{"namespace 0", "", 0, 0, true},
		{"namespace 5", "", 5, 0, false},
		{"URI of namespace 0", namespaceUA, 0, 0, true},
		{"URI of namespace 0 with another index", namespaceUA, 5, 0, true},
		{"another URI", "urn:other", 0, 0, false},
		{"another server", namespaceUA, 0, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			typ := NewNumericNodeID(tc.index, id.AnonymousIdentityTokenEncodingDefaultBinary)
			e := NewExpandedNodeID(typ, tc.uri, tc.srv)
			// The encoder writes the index 0: the wire has the one given.
			buf := NewBuffer(nil)
			nodeID, err := e.NodeID.append(nil, e.NodeID.ns, e.NodeID.EncodingMask()&nodeIDFlags)
			require.NoError(t, err)
			buf.Write(nodeID)
			if tc.uri != "" {
				buf.WriteString(tc.uri)
			}
			if tc.srv != 0 {
				buf.WriteUint32(tc.srv)
			}
			_ = buf.WriteByte(ExtensionObjectBinary)
			buf.WriteByteString(append([]byte{byte(len(body)), 0, 0, 0}, body...))
			require.NoError(t, buf.Error())
			var eo ExtensionObject
			_, err = eo.Decode(buf.Bytes())
			require.NoError(t, err)
			if tc.known {
				require.Equal(t, &AnonymousIdentityToken{PolicyID: string(body)}, eo.Value)
			} else {
				require.Nil(t, eo.Value)
				require.NotNil(t, eo.RawBody)
			}
			b, err := eo.Encode()
			require.NoError(t, err)
			var again ExtensionObject
			_, err = again.Decode(b)
			require.NoError(t, err)
			if tc.known {
				require.Equal(t, eo.Value, again.Value)
			} else {
				require.Equal(t, eo.RawBody, again.RawBody)
			}
		})
	}
}
