// SPDX-License-Identifier: MIT

package ua

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestExpandedNodeIDText: the text of an ExpandedNodeId tells the server and the
// namespace of the node (Part 6 §5.1.12), also in a ReferenceDescription.
func TestExpandedNodeIDText(t *testing.T) {
	for _, tc := range []struct {
		e    *ExpandedNodeID
		want string
	}{
		{&ExpandedNodeID{}, ""},
		{&ExpandedNodeID{NodeID: NewNumericNodeID(0, 85)}, "i=85"},
		{&ExpandedNodeID{NodeID: NewStringNodeID(2, "a;b")}, "ns=2;s=a;b"},
		{NewExpandedNodeID(NewNumericNodeID(0, 5), "urn:x", 0), "nsu=urn:x;i=5"},
		{NewExpandedNodeID(NewNumericNodeID(7, 5), "urn:x", 0), "nsu=urn:x;i=5"},
		{NewExpandedNodeID(NewNumericNodeID(0, 5), "urn:x;y%", 0), "nsu=urn:x%3By%25;i=5"},
		{NewExpandedNodeID(NewNumericNodeID(2, 5), "", 3), "svr=3;ns=2;i=5"},
		{NewExpandedNodeID(NewNumericNodeID(0, 5), "", 3), "svr=3;i=5"},
		{NewExpandedNodeID(NewGUIDNodeID(0, "72962B91-FA75-4AE6-8D28-B404DC7DAF63"), "urn:x", 3), "svr=3;nsu=urn:x;g=72962B91-FA75-4AE6-8D28-B404DC7DAF63"},
		{NewExpandedNodeID(NewByteStringNodeID(0, []byte{1}), "urn:x", 3), "svr=3;nsu=urn:x;b=AQ=="},
		{NewExpandedNodeID(NewNumericNodeID(3, 5), namespaceUA, 0), "i=5"},
	} {
		require.Equal(t, tc.want, tc.e.String())
		ref := &ReferenceDescription{ReferenceTypeID: NewNumericNodeID(0, 35), IsForward: true, NodeID: tc.e, BrowseName: &QualifiedName{},
			DisplayName: &LocalizedText{Text: "X"}, NodeClass: NodeClassObject, TypeDefinition: tc.e}
		require.Equal(t, "→ "+tc.want+" X (Object)", ref.String())
		b, err := json.Marshal(ref)
		require.NoError(t, err)
		var got struct{ NodeID, TypeDefinition string }
		require.NoError(t, json.Unmarshal(b, &got))
		require.Equal(t, tc.want, got.NodeID)
		require.Equal(t, tc.want, got.TypeDefinition)
	}
}
