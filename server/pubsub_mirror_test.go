// SPDX-License-Identifier: MIT

package server

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/ua"
)

// TestWriteMirrorRefused: a mirror write without an information model, or
// for a reader without a SubscribedDataSet node, is refused and makes no node.
func TestWriteMirrorRefused(t *testing.T) {
	t.Parallel()
	mw := &pubsub.MirrorWrite{Reader: 1, Mirror: &ua.SubscribedDataSetMirrorDataType{ParentNodeName: "M"}, Changed: []int{0},
		Fields: []pubsub.ReceivedField{{Name: "x", Value: DataValueFromValue(int32(1))}}}

	bare, err := New(EndPoint("localhost", 0), InsecureNoSecurity())
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = bare.Close() })
	require.ErrorContains(t, bare.writeMirror(mw), "no information model")

	s := mirrorServer(t)
	mw.Reader = 1 << 30
	require.ErrorContains(t, s.writeMirror(mw), "has no SubscribedDataSet node")
}

// TestWriteMirrorFields: the fields a mirror write names but does not carry
// (out of range, or without a value) make no Variable; a field the
// DataSetMetaData describes gets its DataType and ValueRank.
func TestWriteMirrorFields(t *testing.T) {
	t.Parallel()
	s := mirrorServer(t)
	rid := s.componentsByPath()[componentPathKey(pubsub.KindDataSetReader, []string{"conn", "rg", "r"})].id
	md := &ua.DataSetMetaDataType{Fields: []*ua.FieldMetaData{
		{Name: "x", DataType: ua.NewNumericNodeID(0, id.Int32), ValueRank: -1},
		{Name: "y", DataType: ua.NewNumericNodeID(0, id.Double), ValueRank: 1},
	}}
	mw := &pubsub.MirrorWrite{Reader: rid, Mirror: &ua.SubscribedDataSetMirrorDataType{ParentNodeName: "M"}, MetaData: md,
		Changed: []int{-1, 0, 1, 2},
		Fields: []pubsub.ReceivedField{
			{Name: "x", Value: DataValueFromValue(int32(7))},
			{Name: "y"}, // no value
		}}
	require.NoError(t, s.writeMirror(mw))

	s.ps.mu.Lock()
	c := s.ps.model.comps[rid]
	vars := c.mvars
	s.ps.mu.Unlock()
	require.Len(t, vars, 1, "only the field with a value is mirrored")
	x := vars["x"]
	require.NotNil(t, x)
	require.Equal(t, int32(7), x.Value().Value.Value())
	dt, err := x.Attribute(ua.AttributeIDDataType)
	require.NoError(t, err)
	require.Equal(t, uint32(id.Int32), dt.Value.Value.Value().(*ua.ExpandedNodeID).NodeID.IntID())
	vr, err := x.Attribute(ua.AttributeIDValueRank)
	require.NoError(t, err)
	require.Equal(t, int32(-1), vr.Value.Value.Value())
}

func mirrorServer(t *testing.T) *Server {
	t.Helper()
	return pubsubModelServer(t, pubsub.NewConfiguration(nil,
		pubsub.AttachReaderGroups(pubsub.UDPConnection("conn", "opc.udp://239.0.0.1:4840", uint16(4)),
			pubsub.ReaderGroup("rg", pubsub.SetMirror(pubsub.DataSetReader("r", uint16(4), 2, 3, nil), "M")))))
}
