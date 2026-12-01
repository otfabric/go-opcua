// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/pubsub/remote"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// TestPubSubAbsentNodes: the defaults of a namespace decide about the nodes of it
// that do not exist when a client configures the access to them.
func TestPubSubAbsentNodes(t *testing.T) {
	t.Parallel()
	ok, denied := ua.StatusOK, ua.StatusBadUserAccessDenied
	url := pubsubUDPURL(t)
	f := newEnforcement(t, func(f *enforcement) {
		f.ns.AddNewVariableStringNode("there", int32(1))
		c := pubsub.UDPConnection("c", url, uint16(7))
		c.WriterGroups = []*ua.WriterGroupDataType{pubsub.WriterGroup("wg", 1, time.Hour)}
		c.ReaderGroups = []*ua.ReaderGroupDataType{pubsub.ReaderGroup("rg")}
		_, err := f.srv.PubSub().AddConnection(c)
		require.NoError(t, err)
	}, server.WithPubSub(nil), pubsubAdmins())
	v := func(name string) *ua.NodeID { return ua.NewStringNodeID(f.ns.ID(), name) }
	add := func(user string, mask ua.PubSubConfigurationRefMask, change func(*ua.PubSubConfiguration2DataType)) ua.StatusCode {
		t.Helper()
		r := remote.New(f.secured(t, signAndEncrypt, user))
		c := pubsub.UDPConnection("c", url, uint16(7))
		file := &ua.PubSubConfiguration2DataType{Connections: []*ua.PubSubConnectionDataType{c}}
		change(file)
		res, err := r.UpdateConfiguration(context.Background(), file, []*ua.PubSubConfigurationRefDataType{remote.Ref(refAdd, mask, 0, 0, 0)}, true)
		if err != nil {
			require.ErrorIs(t, err, denied)
			return denied
		}
		if st := res.Results[0]; st != ok {
			return st
		}
		// As it was.
		res, err = r.UpdateConfiguration(context.Background(), file, []*ua.PubSubConfigurationRefDataType{remote.Ref(refRemove, mask, 0, 0, 0)}, true)
		require.NoError(t, err)
		require.True(t, res.ChangesApplied)
		return ok
	}
	set := func(d *ua.PublishedDataSetDataType) func(*ua.PubSubConfiguration2DataType) {
		return func(file *ua.PubSubConfiguration2DataType) {
			file.PublishedDataSets = []*ua.PublishedDataSetDataType{d}
		}
	}
	target := func(name string) func(*ua.PubSubConfiguration2DataType) {
		return func(file *ua.PubSubConfiguration2DataType) {
			md := pubsub.DataSetMetaDataOf(pubsub.PublishedDataItems("d", pubsub.Var("v", nid(1), ua.TypeIDInt32)))
			file.Connections[0].ReaderGroups = []*ua.ReaderGroupDataType{pubsub.ReaderGroup("new",
				pubsub.SetTargetVariables(pubsub.DataSetReader("r", uint16(9), 1, 1, md), pubsub.Target(v(name))))}
		}
	}
	items := func(name string) func(*ua.PubSubConfiguration2DataType) {
		return set(pubsub.PublishedDataItems("d", pubsub.Var("v", v(name), ua.TypeIDInt32)))
	}
	action := func(obj, method *ua.NodeID) func(*ua.PubSubConfiguration2DataType) {
		return set(pubsub.PublishedActionMethods("d", []pubsub.Field{{Name: "A", Type: ua.TypeIDInt32}}, nil,
			[]*ua.ActionTargetDataType{pubsub.ActionTargetOf(1, "Run")}, []*ua.ActionMethodDataType{pubsub.ActionMethodOf(obj, method)}))
	}
	all := func(user string, target_, items_, action_ ua.StatusCode) {
		t.Helper()
		require.Equal(t, target_, add(user, refRG, target("later")), "target")
		require.Equal(t, items_, add(user, refPDS, items("later")), "item")
		require.Equal(t, action_, add(user, refPDS, action(v("obj"), v("run"))), "action")
	}
	// No defaults.
	all("alice", ok, ok, ok)

	require.NoError(t, f.srv.SetNamespaceDefaults("urn:test:enforcement", server.NamespaceDefaults{RolePermissions: []*ua.RolePermissionType{
		{RoleID: ua.RoleOperator.NodeID(), Permissions: ua.PermissionTypeRead | ua.PermissionTypeWrite | ua.PermissionTypeCall}}}))
	all("alice", denied, denied, denied)
	all("bob", ok, ok, ok)
	// Objects and Methods of namespaces without defaults.
	require.Equal(t, denied, add("alice", refPDS, action(nid(id.Server), v("run"))))
	require.Equal(t, denied, add("alice", refPDS, action(v("obj"), nid(id.ServerGetMonitoredItems))))
	// The operator's configuration is not checked.
	_, err := f.srv.PubSub().AddPublishedDataSet(pubsub.PublishedDataItems("go", pubsub.Var("v", v("later"), ua.TypeIDInt32)))
	require.NoError(t, err)

	// AccessRestrictions apply to the channel.
	require.NoError(t, f.srv.SetNamespaceDefaults("urn:test:enforcement", server.NamespaceDefaults{
		AccessRestrictions: ua.AccessRestrictionTypeSessionRequired, HasAccessRestrictions: true}))
	all("alice", ok, ok, ok)
	require.NoError(t, f.srv.SetNamespaceDefaults("urn:test:enforcement", server.NamespaceDefaults{}))
	all("alice", ok, ok, ok)
}
