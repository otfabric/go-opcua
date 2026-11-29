// SPDX-License-Identifier: MIT

package uamethod_test

import (
	"context"
	"testing"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uamethod"
	"github.com/stretchr/testify/require"
)

// The contracts of the PubSub configuration model (OPC 10000-14 §9.1.4.5,
// §9.1.5, §9.1.6, §9.1.10 and §9.1.11): all are Optional but Reset.
func TestPubSubModelContracts(t *testing.T) {
	for _, c := range []struct {
		m         *uamethod.Method
		id, typID uint32
		clause    string
		in, out   int
	}{
		{uamethod.DataSetFolderTypeAddPublishedDataItems, id.DataSetFolderTypeAddPublishedDataItems, id.DataSetFolderType, "OPC 10000-14 §9.1.4.5.2", 4, 3},
		{uamethod.DataSetFolderTypeAddPublishedEvents, id.DataSetFolderTypeAddPublishedEvents, id.DataSetFolderType, "OPC 10000-14 §9.1.4.5.3", 6, 2},
		{uamethod.DataSetFolderTypeAddPublishedDataItemsTemplate, id.DataSetFolderTypeAddPublishedDataItemsTemplate, id.DataSetFolderType, "OPC 10000-14 §9.1.4.5.4", 3, 2},
		{uamethod.DataSetFolderTypeAddPublishedEventsTemplate, id.DataSetFolderTypeAddPublishedEventsTemplate, id.DataSetFolderType, "OPC 10000-14 §9.1.4.5.5", 5, 1},
		{uamethod.DataSetFolderTypeRemovePublishedDataSet, id.DataSetFolderTypeRemovePublishedDataSet, id.DataSetFolderType, "OPC 10000-14 §9.1.4.5.6", 1, 0},
		{uamethod.DataSetFolderTypeAddDataSetFolder, id.DataSetFolderTypeAddDataSetFolder, id.DataSetFolderType, "OPC 10000-14 §9.1.4.5.7", 1, 1},
		{uamethod.DataSetFolderTypeRemoveDataSetFolder, id.DataSetFolderTypeRemoveDataSetFolder, id.DataSetFolderType, "OPC 10000-14 §9.1.4.5.8", 1, 0},
		{uamethod.PubSubConnectionTypeAddWriterGroup, id.PubSubConnectionTypeAddWriterGroup, id.PubSubConnectionType, "OPC 10000-14 §9.1.5.3", 1, 1},
		{uamethod.PubSubConnectionTypeAddReaderGroup, id.PubSubConnectionTypeAddReaderGroup, id.PubSubConnectionType, "OPC 10000-14 §9.1.5.4", 1, 1},
		{uamethod.PubSubConnectionTypeRemoveGroup, id.PubSubConnectionTypeRemoveGroup, id.PubSubConnectionType, "OPC 10000-14 §9.1.5.5", 1, 0},
		{uamethod.WriterGroupTypeAddDataSetWriter, id.WriterGroupTypeAddDataSetWriter, id.WriterGroupType, "OPC 10000-14 §9.1.6.4", 1, 1},
		{uamethod.WriterGroupTypeRemoveDataSetWriter, id.WriterGroupTypeRemoveDataSetWriter, id.WriterGroupType, "OPC 10000-14 §9.1.6.5", 1, 0},
		{uamethod.ReaderGroupTypeAddDataSetReader, id.ReaderGroupTypeAddDataSetReader, id.ReaderGroupType, "OPC 10000-14 §9.1.6.10", 1, 1},
		{uamethod.ReaderGroupTypeRemoveDataSetReader, id.ReaderGroupTypeRemoveDataSetReader, id.ReaderGroupType, "OPC 10000-14 §9.1.6.11", 1, 0},
		{uamethod.PubSubStatusTypeEnable, id.PubSubStatusTypeEnable, id.PubSubStatusType, "OPC 10000-14 §9.1.10.2", 0, 0},
		{uamethod.PubSubStatusTypeDisable, id.PubSubStatusTypeDisable, id.PubSubStatusType, "OPC 10000-14 §9.1.10.3", 0, 0},
		{uamethod.PubSubDiagnosticsTypeReset, id.PubSubDiagnosticsTypeReset, id.PubSubDiagnosticsType, "OPC 10000-14 §9.1.11.3", 0, 0},
	} {
		require.Equal(t, c.id, c.m.ID, c.m.String())
		require.Equal(t, c.typID, c.m.ObjectTypeID, c.m.String())
		require.Equal(t, c.clause, c.m.Clause, c.m.String())
		require.Equal(t, c.m == uamethod.PubSubDiagnosticsTypeReset, c.m.Mandatory, c.m.String())
		require.Len(t, c.m.InputArguments(), c.in, c.m.String())
		require.Len(t, c.m.OutputArguments(), c.out, c.m.String())
	}
	// DataSetFieldFlags is an OptionSet of UInt16, an array here.
	flags := uamethod.DataSetFolderTypeAddPublishedDataItems.InputArguments()[2]
	require.Equal(t, ua.NewNumericNodeID(0, id.DataSetFieldFlags), flags.DataType)
	require.Equal(t, int32(1), flags.ValueRank)
	in := uamethod.DataSetFolderTypeAddPublishedDataItemsInput{}
	require.Equal(t, []uint16(nil), in.Pack()[2].Value())
}

// TestCallPubSubModel calls each Method of the families: its outputs, a Bad
// result and outputs of the wrong count.
func TestCallPubSubModel(t *testing.T) {
	ctx := context.Background()
	obj := ua.NewNumericNodeID(1, 5)
	n := ua.NewNumericNodeID(1, 6)
	c := &caller{}
	ok := func(out ...any) {
		c.res = &ua.CallMethodResult{}
		for _, o := range out {
			c.res.OutputArguments = append(c.res.OutputArguments, ua.MustVariant(o))
		}
	}
	versionEO := ua.NewExtensionObject(version)
	results := []ua.StatusCode{ua.StatusBadNodeIDUnknown}

	ok(n, versionEO, results)
	items, err := uamethod.CallDataSetFolderTypeAddPublishedDataItems(ctx, c, obj, nil, nil)
	require.NoError(t, err)
	require.Equal(t, &uamethod.DataSetFolderTypeAddPublishedDataItemsOutput{DataSetNodeID: n, ConfigurationVersion: version, AddResults: results}, items)
	require.Equal(t, ua.NewNumericNodeID(0, id.DataSetFolderTypeAddPublishedDataItems), c.req.MethodID)
	ok(versionEO, n)
	events, err := uamethod.CallDataSetFolderTypeAddPublishedEvents(ctx, c, obj, nil, nil)
	require.NoError(t, err)
	require.Equal(t, n, events.DataSetNodeID)
	ok(n, results)
	tmpl, err := uamethod.CallDataSetFolderTypeAddPublishedDataItemsTemplate(ctx, c, obj, nil, nil)
	require.NoError(t, err)
	require.Equal(t, results, tmpl.AddResults)

	// The Methods whose only output is a NodeId.
	ok(n)
	for name, call := range map[string]func() (*ua.NodeID, error){
		"AddPublishedEventsTemplate": func() (*ua.NodeID, error) {
			o, err := uamethod.CallDataSetFolderTypeAddPublishedEventsTemplate(ctx, c, obj, nil, nil)
			return o.DataSetNodeID, err
		},
		"AddDataSetFolder": func() (*ua.NodeID, error) {
			o, err := uamethod.CallDataSetFolderTypeAddDataSetFolder(ctx, c, obj, nil, nil)
			return o.DataSetFolderNodeID, err
		},
		"AddWriterGroup": func() (*ua.NodeID, error) {
			o, err := uamethod.CallPubSubConnectionTypeAddWriterGroup(ctx, c, obj, nil, nil)
			return o.GroupID, err
		},
		"AddReaderGroup": func() (*ua.NodeID, error) {
			o, err := uamethod.CallPubSubConnectionTypeAddReaderGroup(ctx, c, obj, nil, nil)
			return o.GroupID, err
		},
		"AddDataSetWriter": func() (*ua.NodeID, error) {
			o, err := uamethod.CallWriterGroupTypeAddDataSetWriter(ctx, c, obj, nil, nil)
			return o.DataSetWriterNodeID, err
		},
		"AddDataSetReader": func() (*ua.NodeID, error) {
			o, err := uamethod.CallReaderGroupTypeAddDataSetReader(ctx, c, obj, nil, nil)
			return o.DataSetReaderNodeID, err
		},
	} {
		got, err := call()
		require.NoError(t, err, name)
		require.Equal(t, n, got, name)
	}
	// The Methods without outputs.
	ok()
	none := []func() error{
		func() error { return uamethod.CallDataSetFolderTypeRemovePublishedDataSet(ctx, c, obj, nil, nil) },
		func() error { return uamethod.CallDataSetFolderTypeRemoveDataSetFolder(ctx, c, obj, nil, nil) },
		func() error { return uamethod.CallPubSubConnectionTypeRemoveGroup(ctx, c, obj, nil, nil) },
		func() error { return uamethod.CallWriterGroupTypeRemoveDataSetWriter(ctx, c, obj, nil, nil) },
		func() error { return uamethod.CallReaderGroupTypeRemoveDataSetReader(ctx, c, obj, nil, nil) },
		func() error { return uamethod.CallPubSubStatusTypeEnable(ctx, c, obj, nil) },
		func() error { return uamethod.CallPubSubStatusTypeDisable(ctx, c, obj, nil) },
		func() error { return uamethod.CallPubSubDiagnosticsTypeReset(ctx, c, obj, nil) },
	}
	for i, call := range none {
		require.NoError(t, call(), "call %d", i)
	}

	calls := append(none,
		func() error {
			_, err := uamethod.CallDataSetFolderTypeAddPublishedDataItems(ctx, c, obj, nil, nil)
			return err
		},
		func() error {
			_, err := uamethod.CallDataSetFolderTypeAddPublishedEvents(ctx, c, obj, nil, nil)
			return err
		},
		func() error {
			_, err := uamethod.CallDataSetFolderTypeAddPublishedDataItemsTemplate(ctx, c, obj, nil, nil)
			return err
		},
		func() error {
			_, err := uamethod.CallDataSetFolderTypeAddPublishedEventsTemplate(ctx, c, obj, nil, nil)
			return err
		},
		func() error {
			_, err := uamethod.CallDataSetFolderTypeAddDataSetFolder(ctx, c, obj, nil, nil)
			return err
		},
		func() error {
			_, err := uamethod.CallPubSubConnectionTypeAddWriterGroup(ctx, c, obj, nil, nil)
			return err
		},
		func() error {
			_, err := uamethod.CallPubSubConnectionTypeAddReaderGroup(ctx, c, obj, nil, nil)
			return err
		},
		func() error {
			_, err := uamethod.CallWriterGroupTypeAddDataSetWriter(ctx, c, obj, nil, nil)
			return err
		},
		func() error {
			_, err := uamethod.CallReaderGroupTypeAddDataSetReader(ctx, c, obj, nil, nil)
			return err
		},
	)
	c.res = &ua.CallMethodResult{StatusCode: ua.StatusBadUserAccessDenied}
	for i, call := range calls {
		require.ErrorIs(t, call(), ua.StatusBadUserAccessDenied, "call %d", i)
	}
	ok(int32(1), int32(2), int32(3), int32(4))
	for i, call := range calls {
		require.ErrorIs(t, call(), ua.StatusBadTooManyArguments, "call %d", i)
	}
}
