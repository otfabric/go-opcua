// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/pubsub/remote"
	"github.com/otfabric/go-opcua/pubsub/transport"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/server/pubsubstore"
	"github.com/otfabric/go-opcua/ua"
)

// refusals are the changes of the configuration a server refused, as it logged them.
type refusals struct{ buf syncBuffer }

func (r *refusals) option() server.Option {
	return server.WithSlogLogger(slog.New(callback.SyncHandler{Handler: slog.NewTextHandler(&r.buf, &slog.HandlerOptions{Level: slog.LevelWarn})}))
}

func (r *refusals) require(t *testing.T, by, msg string) {
	t.Helper()
	log := strings.ReplaceAll(r.buf.String(), `\`, "")
	for line := range strings.Lines(log) {
		if strings.Contains(line, "a change of the configuration was refused") && strings.Contains(line, by) && strings.Contains(line, msg) {
			return
		}
	}
	require.Fail(t, "not logged", "%s: %s in\n%s", by, msg, log)
}

func ffConn(name string, pub any, gs ...*ua.WriterGroupDataType) *ua.PubSubConnectionDataType {
	return pubsub.AttachWriterGroups(pubsub.UDPConnection(name, psURL("ff-"+name), pub), gs...)
}

func ffReader(name string) *ua.PubSubConnectionDataType {
	c := ffConn(name, nil)
	c.ReaderGroups = []*ua.ReaderGroupDataType{{Name: "r", Enabled: true, GroupProperties: []*ua.KeyValuePair{}}}
	return c
}

// ffCase is a row of the table of what a PublisherId and the ids of the writers
// of a configuration may be.
type ffCase struct {
	name  string
	conns func() []*ua.PubSubConnectionDataType
	msg   []string // of the refusal, none if it is accepted
}

// The default PublisherId of the servers is UInt64 77.
var ffCases = []ffCase{
	{"not assigned, a Publisher", func() []*ua.PubSubConnectionDataType {
		return []*ua.PubSubConnectionDataType{ffConn("B", nil, idsGroup("h", 1, 1))}
	}, nil},
	{"not assigned, a Subscriber only", func() []*ua.PubSubConnectionDataType {
		return []*ua.PubSubConnectionDataType{ffReader("B")}
	}, nil},
	{"a zero UInteger", func() []*ua.PubSubConnectionDataType {
		return []*ua.PubSubConnectionDataType{ffConn("B", uint16(0), idsGroup("h", 1, 1))}
	}, []string{`connection "B"`, "PublisherId UInt16 0 is invalid"}},
	{"an empty String", func() []*ua.PubSubConnectionDataType {
		return []*ua.PubSubConnectionDataType{ffConn("B", "", idsGroup("h", 1, 1))}
	}, []string{`connection "B"`, `PublisherId String "" is invalid`}},
	{"a WriterGroupId twice for a PublisherId", func() []*ua.PubSubConnectionDataType {
		return []*ua.PubSubConnectionDataType{ffConn("A", uint16(5), idsGroup("g", 4, 1)), ffConn("B", uint16(5), idsGroup("h", 4, 2))}
	}, []string{`connection "B": writer group "h"`, `WriterGroupId 4 is used by writer group "g" of connection "A"`, "PublisherId UInt16 5"}},
	{"a DataSetWriterId twice for a PublisherId", func() []*ua.PubSubConnectionDataType {
		return []*ua.PubSubConnectionDataType{ffConn("A", "pub", idsGroup("g", 4, 9)), ffConn("B", "pub", idsGroup("h", 5, 9))}
	}, []string{`connection "B": writer group "h": writer "w"`, `DataSetWriterId 9 is used by writer "w" of writer group "g" of connection "A"`, `PublisherId String "pub"`}},
	{"a WriterGroupId twice for the default PublisherId", func() []*ua.PubSubConnectionDataType {
		return []*ua.PubSubConnectionDataType{ffConn("A", uint64(77), idsGroup("g", 4, 1)), ffConn("B", nil, idsGroup("h", 4, 2))}
	}, []string{`"h"`, `WriterGroupId 4 is used by writer group "g" of connection "A"`, "PublisherId UInt64 77"}},
	{"the same ids, distinct PublisherIds", func() []*ua.PubSubConnectionDataType {
		return []*ua.PubSubConnectionDataType{ffConn("A", uint16(5), idsGroup("g", 4, 1)), ffConn("B", uint16(6), idsGroup("h", 4, 1)), ffConn("C", nil, idsGroup("h", 4, 1))}
	}, nil},
}

// files is what the directory of a store holds, but for its lock: Windows does
// not let anybody read that while the store is open.
func files(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	for _, e := range entries {
		if e.Name() == "LOCK" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		require.NoError(t, err)
		out[e.Name()] = string(b)
	}
	return out
}

func openDir(t *testing.T, dir string) *pubsubstore.Store {
	t.Helper()
	st, err := pubsubstore.OpenDir(context.Background(), dir, pubsubstore.Options{Owner: psOwner})
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = st.Close() })
	return st
}

// ffServer is a server, that is not started, with the store of a directory.
func ffServer(t *testing.T, dir string, log *refusals) (*server.Server, *pubsubstore.Store) {
	t.Helper()
	st := openDir(t, dir)
	srv, err := server.New(server.EndPoint("localhost", 0), server.InsecureNoSecurity(),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous), testutil.AdminRoles(), testutil.Encrypted(), log.option(),
		server.WithPubSub(nil, pubsub.WithDefaultPublisherID(77)), server.WithPubSubStore(st))
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = srv.Close() })
	return srv, st
}

// standard is the NamespaceArray of a configuration with nothing else.
var standard = []string{"http://opcfoundation.org/UA/"}

func srvURL(srv *server.Server) string { return fmt.Sprintf("opc.tcp://localhost:%d", srv.Port()) }

// TestPubSubFailFastStored: a server does not start with a configuration of its
// store that is not valid, and the file of the store has the bytes it had; nothing
// is replaced in it. Corrected with the store, the server starts, with the
// GroupVersions the configuration had (OPC 10000-14 §6.2.4.1, §6.2.6.1, §6.2.7.1,
// §9.1.2).
func TestPubSubFailFastStored(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, tc := range ffCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir, log := t.TempDir(), &refusals{}
			conns := append(tc.conns(), ffConn("Z", uint16(99), gvGroup(17)))
			srv, st := ffServer(t, dir, log)
			require.NoError(t, st.StorePubSubConfiguration(ctx, configuration2(pubsub.NewConfiguration(nil, conns...)), standard))
			if tc.msg == nil {
				require.NoError(t, srv.Start(ctx))
				got := srv.PubSub().Configuration()
				require.Len(t, got.Connections, len(conns))
				for i, c := range conns {
					require.Len(t, got.Connections[i].WriterGroups, len(c.WriterGroups))
					for j, g := range c.WriterGroups {
						require.Equal(t, g.WriterGroupID, got.Connections[i].WriterGroups[j].WriterGroupID)
					}
				}
				return
			}
			require.NoError(t, srv.Close())
			require.NoError(t, st.Close())
			before := files(t, dir)
			require.NotEmpty(t, before)

			// Every start fails with the same error, and no start writes.
			for range 2 {
				srv, st = ffServer(t, dir, log)
				for range 2 {
					err := srv.Start(ctx)
					require.ErrorIs(t, err, ua.StatusBadConfigurationError)
					for _, m := range tc.msg {
						require.ErrorContains(t, err, m)
					}
					require.Empty(t, srv.PubSub().Configuration().Connections)
					require.ErrorIs(t, srv.PersistPubSubConfiguration(ctx), ua.StatusBadConfigurationError)
					require.Equal(t, before, files(t, dir))
				}
				require.NoError(t, srv.Close())
				require.NoError(t, st.Close())
				require.Equal(t, before, files(t, dir))
			}

			// The recovery: what is invalid is corrected, the rest is not touched.
			st = openDir(t, dir)
			cfg, err := st.LoadPubSubConfiguration(ctx, standard)
			require.NoError(t, err)
			_, err = pubsub.New(configuration1(cfg), pubsub.WithDefaultPublisherID(77))
			require.ErrorIs(t, err, ua.StatusBadConfigurationError)
			for _, c := range cfg.Connections {
				if c.Name == "B" {
					c.PublisherID = ua.MustVariant(uint16(6))
				}
			}
			require.NoError(t, st.StorePubSubConfiguration(ctx, cfg, standard))
			require.NoError(t, st.Close())
			srv, _ = ffServer(t, dir, log)
			require.NoError(t, srv.Start(ctx))
			z := srv.PubSub().Configuration().Connections[len(conns)-1]
			require.Equal(t, "Z", z.Name)
			require.Equal(t, uint32(17), z.WriterGroups[0].MessageSettings.Value.(*ua.UADPWriterGroupMessageDataType).GroupVersion)
		})
	}
}

// TestPubSubFailFastConfigured: the same configurations with WithPubSub, with
// AddConnection and with CloseAndUpdate. What is refused changes neither the
// configuration nor the file of the store, and the reason is logged.
func TestPubSubFailFastConfigured(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, tc := range ffCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv, err := server.New(server.WithPubSub(pubsub.NewConfiguration(nil, tc.conns()...), pubsub.WithDefaultPublisherID(77)))
			if tc.msg == nil {
				require.NoError(t, err)
				require.NoError(t, srv.Close())
			} else {
				require.ErrorIs(t, err, ua.StatusBadConfigurationError)
				for _, m := range tc.msg {
					require.ErrorContains(t, err, m)
				}
			}

			start := func() (*server.Server, *pubsubstore.Store, *remote.Client, string, *refusals) {
				dir, log := t.TempDir(), &refusals{}
				srv, st := ffServer(t, dir, log)
				require.NoError(t, srv.Start(ctx))
				require.NoError(t, srv.ChangePubSubConfiguration(func(rt *pubsub.PubSub) error {
					_, err := rt.AddConnection(ffConn("Z", uint16(99), gvGroup(17)))
					return err
				}))
				return srv, st, remote.New(testutil.NewEncryptedClient(t, srvURL(srv))), dir, log
			}

			srv, _, r, dir, log := start()
			conns := tc.conns()
			last := len(conns) - 1
			for _, c := range conns[:last] {
				_, err := r.AddConnection(ctx, c)
				require.NoError(t, err)
			}
			before, config := files(t, dir), srv.PubSub().Configuration()
			_, err = r.AddConnection(ctx, conns[last])
			if tc.msg == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, ua.StatusBadConfigurationError)
				for _, m := range tc.msg {
					log.require(t, "by=AddConnection", m)
				}
				require.Equal(t, before, files(t, dir))
				requireConfig(t, config, srv.PubSub().Configuration())
			}

			srv, st, r, dir, log := start()
			file := &ua.PubSubConfiguration2DataType{Connections: tc.conns()}
			var refs []*ua.PubSubConfigurationRefDataType
			for i, c := range file.Connections {
				refs = append(refs, remote.Ref(refAdd, refConn, uint16(i), 0, 0))
				for j := range c.WriterGroups {
					refs = append(refs, remote.Ref(refAdd, refWG, uint16(i), uint16(j), 0), remote.Ref(refAdd, refWriter, uint16(i), uint16(j), 0))
				}
			}
			before, config = files(t, dir), srv.PubSub().Configuration()
			res := updateResult(t, r, file, true, refs...)
			require.Equal(t, tc.msg == nil, res.ChangesApplied)
			if tc.msg == nil {
				return
			}
			require.Contains(t, res.Results, ua.StatusBadConfigurationError)
			for _, m := range tc.msg {
				log.require(t, "by=CloseAndUpdate", m)
			}
			require.Equal(t, before, files(t, dir))
			requireConfig(t, config, srv.PubSub().Configuration())

			// Nor is what can be applied of it with another id than configured.
			res = updateResult(t, r, file, false, refs...)
			require.Contains(t, res.Results, ua.StatusBadConfigurationError)
			got := srv.PubSub().Configuration()
			require.NoError(t, pubsub.Validate(got))
			for _, c := range got.Connections {
				for _, g := range c.WriterGroups {
					require.Contains(t, []uint16{1, 4, 5, 7}, g.WriterGroupID)
					for _, w := range g.DataSetWriters {
						require.Contains(t, []uint16{1, 2, 9}, w.DataSetWriterID)
					}
				}
			}
			stored, err := st.LoadPubSubConfiguration(ctx, standard)
			require.NoError(t, err)
			requireConfig(t, got, configuration1(stored))
		})
	}
}

// TestPubSubFailFastMethods: what AddWriterGroup, AddDataSetWriter and a Session
// without the reservation are refused is logged with the component and the one it
// is in conflict with.
func TestPubSubFailFastMethods(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir, log := t.TempDir(), &refusals{}
	srv, _ := ffServer(t, dir, log)
	require.NoError(t, srv.Start(ctx))
	require.NoError(t, srv.ChangePubSubConfiguration(func(rt *pubsub.PubSub) error {
		_, err := rt.AddConnection(ffConn("A", uint16(5), idsGroup("g", 1, 1), idsGroup("h", 2, 2)))
		return err
	}))
	rt := srv.PubSub()
	node := func(kind pubsub.ComponentKind, parent pubsub.ComponentID, name string) (pubsub.ComponentID, *ua.NodeID) {
		c, ok := rt.Lookup(kind, parent, name)
		require.True(t, ok)
		n, ok := srv.PubSubNodeID(c)
		require.True(t, ok)
		return c, n
	}
	cid, conn := node(pubsub.KindConnection, pubsub.Root, "A")
	_, group := node(pubsub.KindWriterGroup, cid, "h")
	mine, other := remote.New(testutil.NewEncryptedClient(t, srvURL(srv))), remote.New(testutil.NewEncryptedClient(t, srvURL(srv)))
	ids, err := mine.ReserveIDs(ctx, transport.ProfileUDPUADP, 1, 1)
	require.NoError(t, err)
	require.Equal(t, []uint16{0x8000}, ids.WriterGroupIDs)
	require.Equal(t, []uint16{0x8000}, ids.DataSetWriterIDs)
	before, config := files(t, dir), rt.Configuration()

	refuse := func(by, msg string, err error) {
		t.Helper()
		require.ErrorIs(t, err, ua.StatusBadConfigurationError)
		log.require(t, by, msg)
	}
	_, err = other.AddWriterGroup(ctx, conn, idsGroup("x", 1, 3))
	refuse("by=AddWriterGroup", `connection "A": writer group "x": WriterGroupId 1 is used by writer group "g" of connection "A": it is unique for the PublisherId UInt16 5`, err)
	_, err = other.AddDataSetWriter(ctx, group, pubsub.DataSetWriter("x", 1, ""))
	refuse("by=AddDataSetWriter", `connection "A": writer group "h": writer "x": DataSetWriterId 1 is used by writer "w" of writer group "g" of connection "A": it is unique for the PublisherId UInt16 5`, err)
	_, err = other.AddWriterGroup(ctx, conn, idsGroup("x", 0x8000, 3))
	refuse(`by="a Method"`, `connection "A": writer group "x": WriterGroupId 32768 is reserved by another Session`, err)
	_, err = other.AddDataSetWriter(ctx, group, pubsub.DataSetWriter("y", 0x8000, ""))
	refuse(`by="a Method"`, `connection "A": writer group "h": writer "y": DataSetWriterId 32768 is reserved by another Session`, err)
	_, err = other.AddConnection(ctx, ffConn("N", uint16(5), idsGroup("z", 9, 0x8000)))
	refuse(`by="a Method"`, `connection "N": writer group "z": writer "w": DataSetWriterId 32768 is reserved by another Session`, err)

	cfg := func(g *ua.WriterGroupDataType) *ua.PubSubConfiguration2DataType {
		return &ua.PubSubConfiguration2DataType{Connections: []*ua.PubSubConnectionDataType{ffConn("A", uint16(5), g)}}
	}
	res := updateResult(t, other, cfg(idsGroup("cu", 0x8000, 3)), true, remote.Ref(refAdd, refWG, 0, 0, 0))
	require.Equal(t, []ua.StatusCode{ua.StatusBadConfigurationError}, res.Results)
	log.require(t, "by=CloseAndUpdate", `connection "A": writer group "cu": WriterGroupId 32768 is reserved by another Session`)
	res = updateResult(t, other, cfg(pubsub.WriterGroup("h", 2, time.Second, pubsub.DataSetWriter("cuw", 0x8000, ""))), true, remote.Ref(refAdd, refWriter, 0, 0, 0))
	require.Equal(t, []ua.StatusCode{ua.StatusBadConfigurationError}, res.Results)
	log.require(t, "by=CloseAndUpdate", `connection "A": writer group "h": writer "cuw": DataSetWriterId 32768 is reserved by another Session`)
	require.Equal(t, before, files(t, dir))
	requireConfig(t, config, rt.Configuration())
}

// TestPubSubFailFastReserved: a CloseAndUpdate that is refused neither uses nor
// ends a reservation of its Session (Part 14 §9.1.3.7.5), nor what the Server
// assigns; the corrected one is applied with the reserved ids.
func TestPubSubFailFastReserved(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir, log := t.TempDir(), &refusals{}
	srv, _ := ffServer(t, dir, log)
	require.NoError(t, srv.Start(ctx))
	require.NoError(t, srv.ChangePubSubConfiguration(func(rt *pubsub.PubSub) error {
		_, err := rt.AddConnection(ffConn("A", uint16(5), idsGroup("g", 1, 1)))
		return err
	}))
	mine, other := remote.New(testutil.NewEncryptedClient(t, srvURL(srv))), remote.New(testutil.NewEncryptedClient(t, srvURL(srv)))
	ids, err := mine.ReserveIDs(ctx, transport.ProfileUDPUADP, 1, 1)
	require.NoError(t, err)
	group, writer := ids.WriterGroupIDs[0], ids.DataSetWriterIDs[0]
	// The group has the ids that are reserved, another one a duplicate.
	update := func(r *remote.Client, dup uint16) *remote.UpdateResult {
		conn := ffConn("A", uint16(5), idsGroup("r", group, writer), idsGroup("d", dup, 3), idsGroup("auto", 0, 0))
		var refs []*ua.PubSubConfigurationRefDataType
		for i := range uint16(3) {
			refs = append(refs, remote.Ref(refAdd, refWG, 0, i, 0), remote.Ref(refAdd, refWriter, 0, i, 0))
		}
		return updateResult(t, r, &ua.PubSubConfiguration2DataType{Connections: []*ua.PubSubConnectionDataType{conn}}, true, refs...)
	}
	before, config := files(t, dir), srv.PubSub().Configuration()
	require.False(t, update(mine, 1).ChangesApplied)
	require.Equal(t, before, files(t, dir))
	requireConfig(t, config, srv.PubSub().Configuration())
	log.require(t, "by=CloseAndUpdate", `connection "A": writer group "d": WriterGroupId 1 is used by writer group "g" of connection "A"`)

	require.False(t, update(other, 2).ChangesApplied)
	log.require(t, "by=CloseAndUpdate", "is reserved by another Session")
	require.Equal(t, before, files(t, dir))

	require.True(t, update(mine, 2).ChangesApplied)
	got := map[string][2]uint16{}
	for _, g := range srv.PubSub().Configuration().Connections[0].WriterGroups {
		got[g.Name] = [2]uint16{g.WriterGroupID, g.DataSetWriters[0].DataSetWriterID}
	}
	require.Equal(t, [2]uint16{group, writer}, got["r"])
	require.Equal(t, [2]uint16{2, 3}, got["d"])
	// The ids of the refused ones are not lost: the next ones are assigned.
	require.Equal(t, [2]uint16{group + 1, writer + 1}, got["auto"])
}

// TestPubSubFailFastGroupVersion: a WriterGroup that is corrected in a store that
// failed to start keeps its GroupVersion if its layout is the one it had, and gets
// a greater one, with a GroupVersion of 0, if it has another one (Part 14
// §6.3.1.1.2, Part 4 §7.43).
func TestPubSubFailFastGroupVersion(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir, log := t.TempDir(), &refusals{}
	group := func(v uint32, id uint16, writers ...uint16) *ua.WriterGroupDataType {
		g := gvGroup(v, writers...)
		g.Name, g.WriterGroupID = fmt.Sprintf("g%d", id), id
		return g
	}
	versions := func(cfg *ua.PubSubConfigurationDataType) (out []uint32) {
		for _, c := range cfg.Connections {
			out = append(out, c.WriterGroups[0].MessageSettings.Value.(*ua.UADPWriterGroupMessageDataType).GroupVersion)
		}
		return out
	}
	// What a server stored, with two PublisherIds, whose second one is then the first.
	srv, st := ffServer(t, dir, log)
	require.NoError(t, srv.Start(ctx))
	require.NoError(t, srv.ChangePubSubConfiguration(func(rt *pubsub.PubSub) error {
		_, err := rt.AddPublishedDataSet(gvDataSet())
		return err
	}))
	for _, c := range []*ua.PubSubConnectionDataType{ffConn("A", uint16(5), group(0, 1, 1)), ffConn("B", uint16(6), group(0, 2, 1, 2))} {
		require.NoError(t, srv.ChangePubSubConfiguration(func(rt *pubsub.PubSub) error {
			_, err := rt.AddConnection(c)
			return err
		}))
	}
	before := versions(srv.PubSub().Configuration())
	require.NoError(t, srv.Close())
	cfg, err := st.LoadPubSubConfiguration(ctx, standard)
	require.NoError(t, err)
	cfg.Connections[1].PublisherID = ua.MustVariant(uint16(5))
	require.NoError(t, st.StorePubSubConfiguration(ctx, cfg, standard))
	require.NoError(t, st.Close())

	srv, st = ffServer(t, dir, log)
	require.ErrorContains(t, srv.Start(ctx), `DataSetWriterId 1 is used by writer "w1" of writer group "g1" of connection "A"`)
	require.NoError(t, srv.Close())
	require.NoError(t, st.Close())

	st = openDir(t, dir)
	cfg, err = st.LoadPubSubConfiguration(ctx, standard)
	require.NoError(t, err)
	g := cfg.Connections[1].WriterGroups[0]
	g.DataSetWriters[0].DataSetWriterID = 3
	g.MessageSettings.Value.(*ua.UADPWriterGroupMessageDataType).GroupVersion = 0
	require.NoError(t, st.StorePubSubConfiguration(ctx, cfg, standard))
	require.NoError(t, st.Close())
	var last []uint32
	for range 2 {
		srv, st = ffServer(t, dir, log)
		require.NoError(t, srv.Start(ctx))
		got := versions(srv.PubSub().Configuration())
		require.Equal(t, before[0], got[0])
		require.Greater(t, got[1], before[1])
		if last != nil {
			require.Equal(t, last, got, "the next restart keeps them")
		}
		last = got
		require.NoError(t, srv.Close())
		require.NoError(t, st.Close())
	}
}
