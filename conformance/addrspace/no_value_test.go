// SPDX-License-Identifier: MIT

package addrspace

import (
	"context"
	"testing"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

const noValueURI = "urn:test:no-value"

const noValueNodeSet = `<?xml version="1.0" encoding="utf-8"?>
<UANodeSet xmlns="http://opcfoundation.org/UA/2011/03/UANodeSet.xsd">
  <NamespaceUris><Uri>` + noValueURI + `</Uri></NamespaceUris>
  <UAVariable NodeId="ns=1;i=1" BrowseName="1:Level" DataType="i=6" AccessLevel="3">
    <DisplayName>Level</DisplayName>
    <References>
      <Reference ReferenceType="i=47" IsForward="false">i=85</Reference>
      <Reference ReferenceType="i=40">i=63</Reference>
    </References>
  </UAVariable>
  <UAVariableType NodeId="ns=1;i=2" BrowseName="1:LevelType" DataType="i=6">
    <DisplayName>LevelType</DisplayName>
    <References><Reference ReferenceType="i=45" IsForward="false">i=63</Reference></References>
  </UAVariableType>
</UANodeSet>`

// TestAttribute_NoValue: the Value is a Mandatory Attribute of a Variable (Part
// 3 §5.6.2), so one that has no value has the Attribute: Bad_NoValue, "There is
// no value available. This status is also used if a Variable is created and no
// default value or no initial value is available" (Part 4 Table 179), with a
// null value (§7.11.1). A MonitoredItem reports it and the value that is
// written then. The Value of a VariableType is Optional (Part 3 §5.6.5).
//
// Regression: it was Bad_AttributeIdInvalid, "The attribute is not supported
// for the specified node".
func TestAttribute_NoValue(t *testing.T) {
	srv, url := newServer(t)
	require.NoError(t, srv.ImportNodeSetXML([]byte(noValueNodeSet)))
	c := newClient(t, url)
	ctx := context.Background()
	ns, err := c.FindNamespace(ctx, noValueURI)
	require.NoError(t, err)
	imported := ua.NewNumericNodeID(ns, 1)

	// One made by the application.
	space, err := srv.Namespace(int(ns))
	require.NoError(t, err)
	made := server.NewNode(ua.NewNumericNodeID(ns, 3), map[ua.AttributeID]*ua.DataValue{
		ua.AttributeIDNodeClass:   server.DataValueFromValue(uint32(ua.NodeClassVariable)),
		ua.AttributeIDBrowseName:  server.DataValueFromValue(&ua.QualifiedName{NamespaceIndex: ns, Name: "Made"}),
		ua.AttributeIDDisplayName: server.DataValueFromValue(ua.NewLocalizedText("Made")),
		ua.AttributeIDDataType:    server.DataValueFromValue(ua.NewNumericNodeID(0, id.Int32)),
		ua.AttributeIDAccessLevel: server.DataValueFromValue(byte(ua.AccessLevelTypeCurrentRead | ua.AccessLevelTypeCurrentWrite)),
	}, nil, nil)
	space.AddNode(made)
	srv.Node(imported).AddRef(made, id.HasComponent, true)

	read := func(n *ua.NodeID, rng string) *ua.DataValue {
		t.Helper()
		res, err := c.Read(ctx, &ua.ReadRequest{
			NodesToRead:        []*ua.ReadValueID{{NodeID: n, AttributeID: ua.AttributeIDValue, IndexRange: rng}},
			TimestampsToReturn: ua.TimestampsToReturnBoth,
		})
		require.NoError(t, err)
		return res.Results[0]
	}
	for _, n := range []*ua.NodeID{imported, made.ID(),
		// Of namespace 0, without <Value> in the NodeSet.
		ua.NewNumericNodeID(0, id.OPCUANamespaceMetadataDefaultUserRolePermissions)} {
		for _, rng := range []string{"", "0:1"} {
			dv := read(n, rng)
			require.Equal(t, ua.StatusBadNoValue, dv.Status, "%v %q", n, rng)
			require.True(t, dv.Value == nil || dv.Value.Value() == nil, "a null value")
		}
	}
	require.Equal(t, ua.StatusBadAttributeIDInvalid, read(ua.NewNumericNodeID(ns, 2), "").Status, "of a VariableType")
	_, err = made.Attribute(ua.AttributeIDValue)
	require.ErrorIs(t, err, ua.StatusBadNoValue)

	// The other Attributes and the References are there.
	refs, err := c.Node(ua.NewNumericNodeID(0, id.ObjectsFolder)).References(ctx, id.HasComponent, ua.BrowseDirectionForward, ua.NodeClassVariable, true)
	require.NoError(t, err)
	require.Contains(t, targets(refs), imported.String())
	dt, err := c.Node(imported).Attribute(ctx, ua.AttributeIDDataType)
	require.NoError(t, err)
	require.True(t, dt.Value().(*ua.NodeID).Equal(ua.NewNumericNodeID(0, id.Int32)))

	notify := make(chan *opcua.PublishNotificationData, 64)
	sub, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: fastInterval}, notify)
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = sub.Cancel(ctx) })
	next := func() *ua.DataValue {
		t.Helper()
		for {
			select {
			case d := <-notify:
				require.NoError(t, d.Error)
				if v, ok := d.Value.(*ua.DataChangeNotification); ok {
					require.Len(t, v.MonitoredItems, 1)
					return v.MonitoredItems[0].Value
				}
			case <-time.After(20 * time.Second):
				t.Fatal("no notification")
			}
		}
	}
	item := opcua.NewMonitoredItemCreateRequestWithDefaults(imported, ua.AttributeIDValue, 1)
	item.RequestedParameters.Filter = opcua.NewDataChangeFilter(ua.DataChangeTriggerStatusValue, ua.DeadbandTypeAbsolute, 1)
	res, err := sub.Monitor(ctx, ua.TimestampsToReturnBoth, item)
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, res.Results[0].StatusCode)
	dv := next()
	require.Equal(t, ua.StatusBadNoValue, dv.Status)
	require.True(t, dv.Value == nil || dv.Value.Value() == nil, "a null value")

	// The value is one of the DataType; a range has nothing to be merged into.
	require.Equal(t, ua.StatusBadTypeMismatch, writeRange(t, c, imported, "", "text"))
	require.Equal(t, ua.StatusBadIndexRangeNoData, writeRange(t, c, imported, "0:1", []int32{1, 2}))
	require.Equal(t, ua.StatusBadNoValue, read(imported, "").Status)
	require.Equal(t, ua.StatusOK, writeRange(t, c, imported, "", int32(7)))
	require.Equal(t, int32(7), read(imported, "").Value.Value())
	dv = next()
	require.Equal(t, ua.StatusOK, dv.Status)
	require.Equal(t, int32(7), dv.Value.Value())
}
