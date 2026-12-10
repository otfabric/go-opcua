// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/pubsub/remote"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// TestPubSubReachAccess: a client needs the rights to what a DataSetWriter of an
// existing PublishedDataSet gives access to, and to what a connection or group
// has when the client changes whom it reaches (OPC 10000-14 §9.1.3.7.6,
// §9.1.6.4).
func TestPubSubReachAccess(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	url, other := pubsubUDPURL(t), pubsubUDPURL(t)
	// A configuration of the operator.
	conf := func(f *enforcement, obj, run *server.Node) *ua.PubSubConfigurationDataType {
		v := func(name string) *ua.NodeID { return ua.NewStringNodeID(f.ns.ID(), name) }
		sets := []*ua.PublishedDataSetDataType{
			pubsub.PublishedDataItems("open", pubsub.Var("v", v("open"), ua.TypeIDInt32)),
			pubsub.PublishedDataItems("secret", pubsub.Var("v", v("secret"), ua.TypeIDInt32)),
			pubsub.PublishedActionMethods("methods", []pubsub.Field{{Name: "A", Type: ua.TypeIDInt32}}, nil,
				[]*ua.ActionTargetDataType{pubsub.ActionTargetOf(1, "Run")}, []*ua.ActionMethodDataType{pubsub.ActionMethodOf(obj.ID(), run.ID())}),
		}
		conn := pubsub.UDPConnection("c", url, uint16(7))
		conn.WriterGroups = []*ua.WriterGroupDataType{
			pubsub.WriterGroup("wg", 1, time.Second, pubsub.DataSetWriter("w", 1, "secret")),
			pubsub.WriterGroup("free", 2, time.Second, pubsub.DataSetWriter("w", 2, "open")),
		}
		reader := pubsub.SetTargetVariables(pubsub.DataSetReader("r", uint16(9), 1, 1, pubsub.DataSetMetaDataOf(sets[0])), pubsub.Target(v("target")))
		conn.ReaderGroups = []*ua.ReaderGroupDataType{pubsub.ReaderGroup("rg", reader), pubsub.ReaderGroup("empty")}
		read := pubsub.UDPConnection("readers", pubsubUDPURL(t), uint16(8))
		read.ReaderGroups = []*ua.ReaderGroupDataType{pubsub.ReaderGroup("rg", reader)}
		return pubsub.NewConfiguration(sets, conn, read)
	}
	f := newEnforcement(t, func(f *enforcement) {
		for _, name := range []string{"open", "secret", "target"} {
			n := f.ns.AddNewVariableStringNode(name, int32(1))
			if name != "open" {
				permit(t, n, ua.RoleOperator, ua.PermissionTypeRead|ua.PermissionTypeWrite)
			}
		}
		obj, run := f.node("obj", ua.NodeClassObject), f.node("run", ua.NodeClassMethod)
		obj.AddRef(run, id.HasComponent, true)
		f.srv.RegisterMethod(obj.ID(), run.ID(), func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
			return nil, ua.StatusOK
		})
		permit(t, obj, ua.RoleOperator, ua.PermissionTypeCall)
		cfg, rt := conf(f, obj, run), f.srv.PubSub()
		for _, d := range cfg.PublishedDataSets {
			_, err := rt.AddPublishedDataSet(d)
			require.NoError(t, err)
		}
		for _, c := range cfg.Connections {
			_, err := rt.AddConnection(c)
			require.NoError(t, err)
		}
	}, server.WithPubSub(nil), server.WithRoleMapper(func(tok ua.IdentityToken) []*ua.NodeID {
		roles := []*ua.NodeID{ua.RoleConfigureAdmin.NodeID()}
		if u, ok := tok.(*ua.UserNameIdentityToken); ok && u.UserName == "bob" {
			roles = append(roles, ua.RoleOperator.NodeID())
		}
		return roles
	}))
	ok, denied := ua.StatusOK, ua.StatusBadUserAccessDenied
	alice, bob := remote.New(f.secured(t, signAndEncrypt, "alice")), remote.New(f.secured(t, signAndEncrypt, "bob"))

	connection := func(url string, change func(*ua.PubSubConnectionDataType)) *ua.PubSubConfiguration2DataType {
		c := pubsub.UDPConnection("c", url, uint16(7))
		change(c)
		return &ua.PubSubConfiguration2DataType{Connections: []*ua.PubSubConnectionDataType{c}}
	}
	wg := func(name string, interval time.Duration, props []*ua.KeyValuePair, ws ...*ua.DataSetWriterDataType) *ua.PubSubConfiguration2DataType {
		return connection(url, func(c *ua.PubSubConnectionDataType) {
			id := map[string]uint16{"wg": 1, "free": 2}[name]
			g := pubsub.WriterGroup(name, id, interval, ws...)
			g.GroupProperties = props
			c.WriterGroups = []*ua.WriterGroupDataType{g}
		})
	}
	rg := func(name string, size uint32, props []*ua.KeyValuePair) *ua.PubSubConfiguration2DataType {
		return connection(url, func(c *ua.PubSubConnectionDataType) {
			g := pubsub.ReaderGroup(name)
			g.MaxNetworkMessageSize, g.GroupProperties = size, props
			c.ReaderGroups = []*ua.ReaderGroupDataType{g}
		})
	}
	kv := []*ua.KeyValuePair{{Key: &ua.QualifiedName{Name: "k"}, Value: ua.MustVariant("v")}}
	named := func(name, url string) *ua.PubSubConfiguration2DataType {
		file := connection(url, func(*ua.PubSubConnectionDataType) {})
		file.Connections[0].Name = name
		return file
	}
	for _, tc := range []struct {
		name string
		file *ua.PubSubConfiguration2DataType
		op   ua.PubSubConfigurationRefMask
		kind ua.PubSubConfigurationRefMask
		want ua.StatusCode // for alice; bob may do all of it
	}{
		{"the peers of an open WriterGroup", wg("free", time.Second, kv), refModify, refWG, ok},
		{"a writer of what anyone reads", wg("free", 0, nil, pubsub.DataSetWriter("w2", 12, "open")), refAdd, refWriter, ok},
		{"a writer without a DataSet", wg("free", 0, nil, pubsub.DataSetWriter("beat", 15, "")), refAdd, refWriter, ok},
		{"a writer", wg("free", 0, nil, pubsub.DataSetWriter("w3", 13, "secret")), refAdd, refWriter, denied},
		{"an Action", wg("free", 0, nil, pubsub.DataSetWriter("w4", 14, "methods")), refAdd, refWriter, denied},
		{"a modified writer", wg("wg", 0, nil, pubsub.DataSetWriter("w", 1, "secret")), refModify, refWriter, denied},
		{"another DataSet", wg("free", 0, nil, pubsub.DataSetWriter("w", 2, "secret")), refModify, refWriter, denied},
		{"no such writer", wg("wg", 0, nil, pubsub.DataSetWriter("none", 1, "open")), refModify, refWriter, ua.StatusBadNoMatch},
		{"the interval", wg("wg", 2*time.Second, nil), refModify, refWG, ok},
		{"the peers of a WriterGroup", wg("wg", 2*time.Second, kv), refModify, refWG, denied},
		{"no such WriterGroup", wg("none", time.Second, kv), refModify, refWG, ua.StatusBadNoMatch},
		{"the size of a ReaderGroup", rg("rg", 1000, nil), refModify, refRG, ok},
		{"the peers of a ReaderGroup", rg("rg", 1000, kv), refModify, refRG, denied},
		{"the peers of an empty ReaderGroup", rg("empty", 0, kv), refModify, refRG, ok},
		{"no such ReaderGroup", rg("none", 0, kv), refModify, refRG, ua.StatusBadNoMatch},
		{"the Address of writers", named("c", other), refModify, refConn, denied},
		{"the Address of readers", named("readers", other), refModify, refConn, denied},
		{"no such connection", named("none", other), refModify, refConn, ua.StatusBadNoMatch},
	} {
		ref := remote.Ref(tc.op, tc.kind, 0, 0, 0)
		require.Equal(t, []ua.StatusCode{tc.want}, updateResult(t, alice, tc.file, false, ref).Results, tc.name)
		if tc.want == denied {
			require.Equal(t, []ua.StatusCode{ok}, updateResult(t, bob, tc.file, false, ref).Results, tc.name)
		}
	}
	// Other fields of a connection.
	require.Equal(t, []ua.StatusCode{ok}, updateResult(t, alice, connection(other, func(c *ua.PubSubConnectionDataType) { c.PublisherID = ua.MustVariant(uint16(17)) }), false,
		remote.Ref(refModify, refConn, 0, 0, 0)).Results)

	// The Methods.
	conns, err := alice.Connections(ctx)
	require.NoError(t, err)
	byName := func(cs []remote.Component, name string) *ua.NodeID {
		i := slices.IndexFunc(cs, func(c remote.Component) bool { return c.Name == name })
		require.GreaterOrEqual(t, i, 0)
		return cs[i].NodeID
	}
	conn := byName(conns, "c")
	groups, err := alice.WriterGroups(ctx, conn)
	require.NoError(t, err)
	group := byName(groups, "wg")
	w := pubsub.DataSetWriter("byMethod", 21, "secret")
	_, err = alice.AddDataSetWriter(ctx, group, w)
	require.ErrorIs(t, err, denied)
	_, err = alice.AddWriterGroup(ctx, conn, pubsub.WriterGroup("byMethod", 22, time.Second, w))
	require.ErrorIs(t, err, denied)
	nc := pubsub.UDPConnection("byMethod", other, uint16(23))
	nc.WriterGroups = []*ua.WriterGroupDataType{pubsub.WriterGroup("g", 24, time.Second, w)}
	_, err = alice.AddConnection(ctx, nc)
	require.ErrorIs(t, err, denied)
	_, err = bob.AddDataSetWriter(ctx, group, w)
	require.NoError(t, err)
	_, err = bob.AddWriterGroup(ctx, conn, pubsub.WriterGroup("byMethod", 22, time.Second, pubsub.DataSetWriter("w", 25, "secret")))
	require.NoError(t, err)
	// Removing needs no rights to the data.
	require.Equal(t, []ua.StatusCode{ok}, updateResult(t, alice, wg("wg", 0, nil, w), false, remote.Ref(refRemove, refWriter, 0, 0, 0)).Results)
}
