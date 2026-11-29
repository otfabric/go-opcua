// SPDX-License-Identifier: MIT

package opcua

import (
	"context"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// TestExtensionObjectRoundTrip_Server: a server that has no Go type for an
// ExtensionObject hands back what a client wrote, or passed to a Method, as
// it was encoded: the TypeId, the encoding and the body. So does a client
// with what it read.
func TestExtensionObjectRoundTrip_Server(t *testing.T) {
	ctx := context.Background()
	srv, err := server.New(server.InsecureNoSecurity(), server.EnableAuthMode(ua.UserTokenTypeAnonymous), server.EndPoint("localhost", 0))
	require.NoError(t, err)
	ns := server.NewNodeNameSpace(srv, "urn:test:eo")
	objects := srv.Node(ua.NewNumericNodeID(0, id.ObjectsFolder))
	typeID := []byte{0x02, 0x07, 0x00, 0xf0, 0xff, 0xff, 0xff}
	var want []byte
	var eos []*ua.ExtensionObject
	for _, w := range [][]byte{
		{0x00},                         // no body
		{0x01, 0xff, 0xff, 0xff, 0xff}, // the null length
		{0x01, 0x00, 0x00, 0x00, 0x00}, // a body of length zero
		{0x01, 0x03, 0x00, 0x00, 0x00, 0xaa, 0, 0xbb},      // a body
		{0x02, 0x04, 0x00, 0x00, 0x00, '<', 'a', '/', '>'}, // an XML body
	} {
		w = append(append([]byte{}, typeID...), w...)
		eo := new(ua.ExtensionObject)
		n, err := eo.Decode(w)
		require.NoError(t, err)
		require.Equal(t, len(w), n)
		eos = append(eos, eo)
		want = append(want, w...)
	}
	node := ns.AddNewVariableStringNode("v", []*ua.ExtensionObject{ua.NewExtensionObject(&ua.Range{})})
	// Its values are of any structure.
	require.NoError(t, node.SetAttribute(ua.AttributeIDDataType, server.DataValueFromValue(ua.NewNumericNodeID(0, id.Structure))))
	objects.AddRef(node, id.HasComponent, true)
	method := ua.NewNumericNodeID(ns.ID(), 5000)
	m := ns.AddNode(server.NewNode(method, map[ua.AttributeID]*ua.DataValue{
		ua.AttributeIDNodeClass:   server.DataValueFromValue(uint32(ua.NodeClassMethod)),
		ua.AttributeIDBrowseName:  server.DataValueFromValue(&ua.QualifiedName{NamespaceIndex: ns.ID(), Name: "Echo"}),
		ua.AttributeIDDisplayName: server.DataValueFromValue(ua.NewLocalizedText("Echo")),
	}, nil, nil))
	objects.AddRef(m, id.HasComponent, true)
	arg := []*ua.Argument{{Name: "Values", DataType: ua.NewNumericNodeID(0, id.Structure), ValueRank: 1}}
	require.NoError(t, m.SetMethodArguments(arg, arg))
	srv.RegisterMethod(ua.NewNumericNodeID(0, id.ObjectsFolder), method, func(_ context.Context, _, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		return args, ua.StatusOK
	})
	require.NoError(t, srv.Start(ctx))
	cleanup.Register(t, func() { _ = srv.Close() })
	c := dynClient(t, srv.URLs()[0])

	check := func(v *ua.Variant) {
		t.Helper()
		got := v.Value().([]*ua.ExtensionObject)
		require.Len(t, got, len(eos))
		var b []byte
		for _, eo := range got {
			w, err := eo.Encode()
			require.NoError(t, err)
			b = append(b, w...)
		}
		require.Equal(t, want, b)
	}

	st, err := c.WriteValue(ctx, node.ID(), &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(eos)})
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, st)
	dv, err := c.ReadValue(ctx, node.ID())
	require.NoError(t, err)
	check(dv.Value)
	// And once more, with what the client decoded.
	st, err = c.WriteValue(ctx, node.ID(), &ua.DataValue{EncodingMask: ua.DataValueValue, Value: dv.Value})
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, st)
	dv, err = c.ReadValue(ctx, node.ID())
	require.NoError(t, err)
	check(dv.Value)

	res, err := c.CallMethod(ctx, ua.NewNumericNodeID(0, id.ObjectsFolder), method, eos)
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, res.StatusCode)
	check(res.OutputArguments[0])

	ch := make(chan *PublishNotificationData, 8)
	sub, err := c.Subscribe(ctx, &SubscriptionParameters{Interval: 50 * time.Millisecond}, ch)
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = sub.Cancel(context.Background()) })
	_, err = sub.Monitor(ctx, ua.TimestampsToReturnBoth, NewMonitoredItemCreateRequestWithDefaults(node.ID(), ua.AttributeIDValue, 1))
	require.NoError(t, err)
	for {
		select {
		case n := <-ch:
			require.NoError(t, n.Error)
			if dc, ok := n.Value.(*ua.DataChangeNotification); ok {
				check(dc.MonitoredItems[0].Value.Value)
				return
			}
		case <-time.After(20 * time.Second):
			t.Fatal("no data change")
		}
	}
}
