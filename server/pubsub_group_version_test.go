// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/fakeclock"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/pubsub/remote"
	"github.com/otfabric/go-opcua/pubsub/uadp"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/server/pubsubstore"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx/fxstore"
	"github.com/otfabric/go-opcua/uafx/fxstore/storetest"
)

// settleClock is a manual clock of the attempts to settle the PubSub store
// (server.WithPubSubSettleClock): the test runs them instead of waiting the
// second, or more, before each.
type settleClock struct{ *fakeclock.Clock }

func newSettleClock() settleClock { return settleClock{fakeclock.New(time.Unix(1_700_000_000, 0))} }

func (c settleClock) option() server.Option { return server.WithPubSubSettleClock(c.Clock) }

// eventually waits for cond, and lets the next attempt to settle fall due
// before each try: one Advance of PubSubSettleMin runs one at most, as the
// time between two is at least that.
func (c settleClock) eventually(t *testing.T, cond func() bool) {
	t.Helper()
	require.Eventually(t, func() bool {
		if cond() {
			return true
		}
		c.Advance(server.PubSubSettleMin)
		return false
	}, 20*time.Second, 5*time.Millisecond)
}

// wire records the GroupVersion and the DataSetWriterIds of the data messages
// that arrive at a UDP port.
type wire struct {
	url string
	mu  sync.Mutex
	got []string
}

func newWire(t *testing.T) *wire {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	w := &wire{url: fmt.Sprintf("opc.udp://127.0.0.1:%d", c.LocalAddr().(*net.UDPAddr).Port)}
	done := make(chan struct{})
	cleanup.Register(t, func() { _ = c.Close(); <-done })
	go func() {
		defer close(done)
		b := make([]byte, 1<<16)
		for {
			n, err := c.Read(b)
			if err != nil {
				return
			}
			nm, err := uadp.Decode(b[:n], nil)
			if err != nil || nm.Discovery != nil {
				continue
			}
			var ids []uint16
			for _, m := range nm.Messages {
				ids = append(ids, m.DataSetWriterID)
			}
			w.mu.Lock()
			w.got = append(w.got, onWire(nm.GroupHeader.GroupVersion, ids...))
			w.mu.Unlock()
		}
	}()
	return w
}

func onWire(v uint32, ids ...uint16) string { return fmt.Sprint(v, ids) }

func (w *wire) all() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.got)
}

// wait waits for messages with the GroupVersion v and the writers ids.
func (w *wire) wait(t *testing.T, v uint32, ids ...uint16) {
	t.Helper()
	require.Eventually(t, func() bool { return slices.Contains(w.all(), onWire(v, ids...)) }, 10*time.Second, 5*time.Millisecond, "%v", onWire(v, ids...))
}

// quiet: no messages but those on their way, which a busy machine may deliver
// late. A WriterGroup that publishes has one every few milliseconds.
func (w *wire) quiet(t *testing.T) {
	t.Helper()
	n := -1
	require.Eventually(t, func() bool {
		before := n
		n = len(w.all())
		return n == before
	}, 10*time.Second, 100*time.Millisecond, "a WriterGroup that is held back publishes")
}

// resumes: messages again.
func (w *wire) resumes(t *testing.T) {
	t.Helper()
	n := len(w.all())
	require.Eventually(t, func() bool { return len(w.all()) > n+2 }, 10*time.Second, 5*time.Millisecond)
}

// oneLayout: no GroupVersion is that of two layouts.
func (w *wire) oneLayout(t *testing.T) {
	t.Helper()
	seen := map[string]string{}
	for _, x := range w.all() {
		var v string
		_, _ = fmt.Sscan(x, &v)
		if old, ok := seen[v]; ok {
			require.Equal(t, old, x)
		}
		seen[v] = x
	}
}

func gvDataSet() *ua.PublishedDataSetDataType {
	return pubsub.PublishedDataItems("pds", pubsub.Var("a", nid(id.ServerServerStatusCurrentTime), ua.TypeIDDateTime))
}

func gvWriter(id uint16) *ua.DataSetWriterDataType {
	return pubsub.DataSetWriter(fmt.Sprintf("w%d", id), id, "pds")
}

func gvGroup(v uint32, ids ...uint16) *ua.WriterGroupDataType {
	g := pubsub.WriterGroup("wg", 7, 10*time.Millisecond)
	for _, x := range ids {
		g.DataSetWriters = append(g.DataSetWriters, gvWriter(x))
	}
	ms := g.MessageSettings.Value.(*ua.UADPWriterGroupMessageDataType)
	ms.GroupVersion = v
	// Undefined leaves the order open and is no layout (Part 14 §6.3.1.1.3).
	ms.DataSetOrdering = ua.DataSetOrderingTypeAscendingWriterID
	ms.NetworkMessageContentMask |= ua.UADPNetworkMessageContentMaskGroupHeader | ua.UADPNetworkMessageContentMaskGroupVersion
	return g
}

func gvConn(url string, g ...*ua.WriterGroupDataType) *ua.PubSubConnectionDataType {
	c := pubsub.UDPConnection("C", url, uint16(5))
	c.WriterGroups = g
	return c
}

// versionIn is the GroupVersion of the group of gvConn in cfg, 0 without it.
func versionIn(cfg *ua.PubSubConfigurationDataType) uint32 {
	if len(cfg.Connections) == 0 || len(cfg.Connections[0].WriterGroups) == 0 {
		return 0
	}
	return cfg.Connections[0].WriterGroups[0].MessageSettings.Value.(*ua.UADPWriterGroupMessageDataType).GroupVersion
}

func gvIDs(rt *pubsub.PubSub) (conn, group pubsub.ComponentID) {
	conn, _ = rt.Lookup(pubsub.KindConnection, pubsub.Root, "C")
	group, _ = rt.Lookup(pubsub.KindWriterGroup, conn, "wg")
	return conn, group
}

// setUp configures the group of gvGroup.
func gvSetUp(t *testing.T, srv *server.Server, url string, g *ua.WriterGroupDataType) {
	t.Helper()
	require.NoError(t, srv.ChangePubSubConfiguration(func(rt *pubsub.PubSub) error {
		if _, err := rt.AddPublishedDataSet(gvDataSet()); err != nil {
			return err
		}
		_, err := rt.AddConnection(gvConn(url, g))
		return err
	}))
}

func addWriter(id uint16) func(*pubsub.PubSub) error {
	return func(rt *pubsub.PubSub) error {
		_, g := gvIDs(rt)
		_, err := rt.AddDataSetWriter(g, gvWriter(id))
		return err
	}
}

func removeWriter(id uint16) func(*pubsub.PubSub) error {
	return func(rt *pubsub.PubSub) error {
		_, g := gvIDs(rt)
		w, _ := rt.Lookup(pubsub.KindDataSetWriter, g, fmt.Sprintf("w%d", id))
		return rt.RemoveDataSetWriter(w)
	}
}

func gvOf(t *testing.T, rt *pubsub.PubSub) uint32 {
	t.Helper()
	_, g := gvIDs(rt)
	v, err := rt.GroupVersion(g)
	require.NoError(t, err)
	return v
}

// gvProperty is the node of the GroupVersion Property of the group.
func gvProperty(t *testing.T, c *opcua.Client, srv *server.Server) *opcua.Node {
	t.Helper()
	_, g := gvIDs(srv.PubSub())
	n, ok := srv.PubSubNodeID(g)
	require.True(t, ok)
	prop, err := c.Node(n).TranslateBrowsePathsToNodeIDs(context.Background(), []*ua.QualifiedName{{Name: "MessageSettings"}, {Name: "GroupVersion"}})
	require.NoError(t, err)
	return c.Node(prop)
}

func readVersion(t *testing.T, n *opcua.Node) uint32 {
	t.Helper()
	v, err := n.Value(context.Background())
	require.NoError(t, err)
	return v.Value().(uint32)
}

// TestGroupVersionEverywhere: the GroupVersion of a WriterGroup is the same on
// the wire, in the runtime, its Property, the PubSubConfiguration file and the
// store, follows the layout, and is the same after a restart (Part 14
// §6.3.1.1.2, §9.1.2).
func TestGroupVersionEverywhere(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	backend := &fxstore.MemoryStore{}
	p := startPSStore(t, backend, nil)
	w := newWire(t)
	gvSetUp(t, p.srv, w.url, gvGroup(0, 1))
	c := testutil.NewEncryptedClient(t, p.url)
	r := remote.New(c)
	check := func(ids ...uint16) uint32 {
		t.Helper()
		v := gvOf(t, p.rt)
		require.NotZero(t, v)
		require.Equal(t, v, versionIn(p.rt.Configuration()))
		require.Equal(t, v, versionIn(p.stored(t)))
		require.Equal(t, v, readVersion(t, gvProperty(t, c, p.srv)))
		file, err := r.ReadConfiguration(ctx)
		require.NoError(t, err)
		require.Equal(t, v, versionIn(configuration1(file)))
		w.wait(t, v, ids...)
		return v
	}
	v1 := check(1)

	// The Property changes with the layout.
	prop := gvProperty(t, c, p.srv)
	notify := make(chan *opcua.PublishNotificationData, 16)
	sub, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: 10 * time.Millisecond}, notify)
	require.NoError(t, err)
	_, err = sub.Monitor(ctx, ua.TimestampsToReturnBoth, opcua.NewMonitoredItemCreateRequestWithDefaults(prop.ID, ua.AttributeIDValue, 1))
	require.NoError(t, err)
	seen := func(want uint32) {
		t.Helper()
		for deadline := time.After(10 * time.Second); ; {
			select {
			case n := <-notify:
				if dc, ok := n.Value.(*ua.DataChangeNotification); ok {
					for _, m := range dc.MonitoredItems {
						if m.Value.Value.Value() == want {
							return
						}
					}
				}
			case <-deadline:
				t.Fatalf("no notification of %d", want)
			}
		}
	}
	seen(v1)

	_, g := gvIDs(p.rt)
	group, _ := p.srv.PubSubNodeID(g)
	writer, err := r.AddDataSetWriter(ctx, group, gvWriter(2))
	require.NoError(t, err)
	v2 := check(1, 2)
	require.Greater(t, v2, v1)
	seen(v2)

	// What is not the layout.
	require.NoError(t, r.Disable(ctx, writer))
	require.NoError(t, r.Enable(ctx, writer))
	require.Equal(t, v2, check(1, 2))

	// A CloseAndUpdate and its Revert, which is a layout there was.
	require.Equal(t, ua.StatusOK, p.call(t, func(ctx context.Context) ua.StatusCode {
		u, sc := p.srv.UpdatePubSubConfiguration(ctx, configuration2(pubsub.NewConfiguration(nil, gvConn(w.url, gvGroup(0, 3)))), true,
			[]*ua.PubSubConfigurationRefDataType{remote.Ref(refAdd, refWriter, 0, 0, 0)})
		if sc != ua.StatusOK || !u.ChangesApplied {
			return ua.StatusBadUnexpectedError
		}
		v3 := gvOf(t, p.rt)
		if v3 <= v2 || u.Revert() != nil || gvOf(t, p.rt) <= v3 {
			return ua.StatusBadInternalError
		}
		return ua.StatusOK
	}))
	v4 := check(1, 2)
	require.Greater(t, v4, v2+1)

	p = p.restart(t, backend, nil)
	require.Equal(t, v4, gvOf(t, p.rt))
	c = testutil.NewEncryptedClient(t, p.url)
	r = remote.New(c)
	require.Equal(t, v4, check(1, 2))
	// The first change after it is greater.
	require.NoError(t, p.srv.ChangePubSubConfiguration(removeWriter(2)))
	require.Greater(t, check(1), v4)

	// A Property that outlives its group.
	_, g = gvIDs(p.rt)
	n := p.srv.Node(gvProperty(t, c, p.srv).ID)
	require.NoError(t, p.srv.ChangePubSubConfiguration(func(rt *pubsub.PubSub) error { return rt.RemoveWriterGroup(g) }))
	require.Equal(t, ua.StatusBadNodeIDUnknown, n.Value().Status)
}

// TestGroupVersionUpdate: the explicit GroupVersion of a CloseAndUpdate (Part
// 4 §7.43): a lower one is refused, a greater one taken, 0 leaves it to the
// layout, and one that is kept with another layout is replaced.
func TestGroupVersionUpdate(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	p := startPSStore(t, &fxstore.MemoryStore{}, nil)
	w := newWire(t)
	gvSetUp(t, p.srv, w.url, gvGroup(10, 1))
	w.wait(t, 10, 1)
	r := remote.New(testutil.NewEncryptedClient(t, p.url))
	update := func(conn *ua.PubSubConnectionDataType, refs ...*ua.PubSubConfigurationRefDataType) []ua.StatusCode {
		t.Helper()
		res, err := r.UpdateConfiguration(ctx, configuration2(pubsub.NewConfiguration(nil, conn)), refs, true)
		require.NoError(t, err)
		return res.Results
	}
	modify := remote.Ref(refModify, refWG, 0, 0, 0)
	add, remove := remote.Ref(refAdd, refWG, 0, 0, 0), remote.Ref(refRemove, refWG, 0, 0, 0)
	lower := []ua.StatusCode{ua.StatusBadConfigurationError}
	before := p.rt.Configuration()
	require.Equal(t, lower, update(gvConn(w.url, gvGroup(9)), modify))
	require.Equal(t, []ua.StatusCode{ua.StatusOK, ua.StatusBadConfigurationError}, update(gvConn(w.url, gvGroup(9)), remove, add))
	// Another name, the same WriterGroupId.
	other := gvGroup(9)
	other.Name = "other"
	require.Equal(t, []ua.StatusCode{ua.StatusOK, ua.StatusBadConfigurationError},
		update(gvConn(w.url, gvGroup(0), other), remove, remote.Ref(refAdd, refWG, 0, 1, 0)))
	// Another connection that sends the same: the runtime refuses it.
	moved := gvConn(w.url, gvGroup(9, 1))
	moved.Name = "D"
	_, err := r.UpdateConfiguration(ctx, configuration2(pubsub.NewConfiguration(nil, gvConn(w.url), moved)), []*ua.PubSubConfigurationRefDataType{
		remote.Ref(refRemove, refConn, 0, 0, 0), remote.Ref(refAdd, refConn, 1, 0, 0), remote.Ref(refAdd, refWG, 1, 0, 0), remote.Ref(refAdd, refWriter, 1, 0, 0)}, true)
	require.ErrorIs(t, err, ua.StatusBadConfigurationError)
	requireConfig(t, before, p.rt.Configuration())
	require.Equal(t, uint32(10), gvOf(t, p.rt))
	// A group there is not, and a group that is new.
	other = gvGroup(9)
	other.Name, other.WriterGroupID = "new", 8
	require.Equal(t, []ua.StatusCode{ua.StatusBadNoMatch}, update(gvConn(w.url, other), modify))
	require.Equal(t, []ua.StatusCode{ua.StatusOK}, update(gvConn(w.url, other), add))

	// 0 and the same one keep it with the layout.
	for _, v := range []uint32{0, 10} {
		g := gvGroup(v)
		g.KeepAliveTime = 5000 + float64(v)
		require.Equal(t, []ua.StatusCode{ua.StatusOK}, update(gvConn(w.url, g), modify))
		require.Equal(t, uint32(10), gvOf(t, p.rt))
	}
	require.Equal(t, []ua.StatusCode{ua.StatusOK}, update(gvConn(w.url, gvGroup(20)), modify))
	require.Equal(t, uint32(20), gvOf(t, p.rt))
	w.wait(t, 20, 1)
	g := gvGroup(20)
	g.MessageSettings.Value.(*ua.UADPWriterGroupMessageDataType).NetworkMessageContentMask |= ua.UADPNetworkMessageContentMaskTimestamp
	require.Equal(t, []ua.StatusCode{ua.StatusOK}, update(gvConn(w.url, g), modify))
	v := gvOf(t, p.rt)
	require.Greater(t, v, uint32(20))
	w.wait(t, v, 1)
	// With a DataSetWriter of the same update it is one version.
	g = gvGroup(v+1000, 1, 2)
	require.Equal(t, []ua.StatusCode{ua.StatusOK, ua.StatusOK}, update(gvConn(w.url, g), modify, remote.Ref(refAdd, refWriter, 0, 0, 1)))
	require.Equal(t, v+1000, gvOf(t, p.rt))
	w.wait(t, v+1000, 1, 2)
	w.oneLayout(t)
}

// refusing is a PubSubConfigurationHook that calls f.
type refusing struct {
	f func(ch *server.PubSubChange) error
}

func (h *refusing) PubSubConfigurationChanged(ch *server.PubSubChange) error { return h.f(ch) }
func (h *refusing) HeldPubSubIDs() (_, _ []uint16, refuse bool)              { return nil, nil, false }

// TestGroupVersionRefused: a change that the hook or the store refuses leaves
// the GroupVersion and uses none, and no one sees it meanwhile.
func TestGroupVersionRefused(t *testing.T) {
	t.Parallel()
	f := storetest.NewFaulty(&fxstore.MemoryStore{})
	p := startPSStore(t, f, nil)
	w := newWire(t)
	gvSetUp(t, p.srv, w.url, gvGroup(10, 1))
	w.wait(t, 10, 1)
	c := testutil.NewEncryptedClient(t, p.url)
	r := remote.New(c)
	raise := func(rt *pubsub.PubSub) error {
		conn, g := gvIDs(rt)
		if err := rt.RemoveWriterGroup(g); err != nil {
			return err
		}
		_, err := rt.AddWriterGroup(conn, gvGroup(math.MaxUint32, 1))
		return err
	}
	again := func(rt *pubsub.PubSub) error {
		conn, _ := gvIDs(rt)
		if err := rt.RemoveConnection(conn); err != nil {
			return err
		}
		_, err := rt.AddConnection(gvConn(w.url, gvGroup(30, 1, 2)))
		return err
	}
	for name, change := range map[string]func(*pubsub.PubSub) error{
		"DataSetWriter": addWriter(2), "explicit": raise, "connection": again,
		"DataSet": func(rt *pubsub.PubSub) error {
			d, _ := rt.Lookup(pubsub.KindPublishedDataSet, pubsub.Root, "pds")
			return rt.RemovePublishedDataSet(d)
		},
	} {
		before, prop := p.rt.Configuration(), gvProperty(t, c, p.srv)
		p.srv.SetPubSubConfigurationHook(&refusing{f: func(*server.PubSubChange) error {
			if name == "DataSetWriter" {
				require.Equal(t, uint32(10), readVersion(t, prop))
				file, err := r.ReadConfiguration(context.Background())
				require.NoError(t, err)
				requireConfig(t, before, configuration1(file))
			}
			w.quiet(t)
			return ua.StatusBadResourceUnavailable
		}})
		require.ErrorIs(t, p.srv.ChangePubSubConfiguration(change), ua.StatusBadResourceUnavailable, name)
		requireConfig(t, before, p.rt.Configuration(), name)
		p.srv.SetPubSubConfigurationHook(nil)
		f.FailApply(storetest.FailNotCommitted)
		require.ErrorIs(t, p.srv.ChangePubSubConfiguration(change), ua.StatusBadInternalError, name)
		requireConfig(t, before, p.rt.Configuration(), name)
		requireConfig(t, before, p.stored(t), name)
		require.Equal(t, uint32(10), gvOf(t, p.rt), name)
		w.resumes(t)
	}
	for _, x := range w.all() {
		require.Equal(t, onWire(10, 1), x)
	}
	// A DataSetWriter change of nothing.
	require.NoError(t, p.srv.ChangePubSubConfiguration(func(rt *pubsub.PubSub) error {
		return errors.Join(addWriter(2)(rt), removeWriter(2)(rt))
	}))
	require.Equal(t, uint32(10), gvOf(t, p.rt))
}

// TestGroupVersionExhaustedUpdate: a change that needs a GroupVersion after the
// last one is refused.
func TestGroupVersionExhaustedUpdate(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	p := startPSStore(t, &fxstore.MemoryStore{}, nil)
	w := newWire(t)
	gvSetUp(t, p.srv, w.url, gvGroup(math.MaxUint32, 1))
	before := p.rt.Configuration()
	r := remote.New(testutil.NewEncryptedClient(t, p.url))
	for _, op := range []ua.PubSubConfigurationRefMask{refAdd, refRemove} {
		_, err := r.UpdateConfiguration(ctx, configuration2(pubsub.NewConfiguration(nil, gvConn(w.url, gvGroup(0, 2, 1)))),
			[]*ua.PubSubConfigurationRefDataType{remote.Ref(op, refWriter, 0, 0, uint16(op/refRemove))}, true)
		require.ErrorIs(t, err, ua.StatusBadConfigurationError)
	}
	require.ErrorIs(t, p.srv.ChangePubSubConfiguration(addWriter(2)), pubsub.ErrGroupVersionExhausted)
	requireConfig(t, before, p.rt.Configuration())
	requireConfig(t, before, p.stored(t))

	// The layout of a restart without a DataSetWriter that is not persisted
	// needs one too.
	np := gvWriter(1)
	np.DataSetWriterProperties = []*ua.KeyValuePair{{Key: &ua.QualifiedName{Name: "NotPersisted"}, Value: ua.MustVariant(true)}}
	g := gvGroup(math.MaxUint32)
	g.WriterGroupID, np.DataSetWriterID = 8, 8
	g.DataSetWriters = []*ua.DataSetWriterDataType{np}
	conn := gvConn(psURL("np"), g)
	conn.Name = "NP"
	err := p.srv.ChangePubSubConfiguration(func(rt *pubsub.PubSub) error {
		_, err := rt.AddConnection(conn)
		return err
	})
	require.ErrorIs(t, err, ua.StatusBadConfigurationError)
	require.ErrorIs(t, err, pubsub.ErrGroupVersionExhausted)
	requireConfig(t, before, p.rt.Configuration())
}

// TestGroupVersionNotPersisted: a WriterGroup is persisted without its
// DataSetWriters with NotPersisted TRUE (Part 14 §9.1.2), which is another
// layout, with a GroupVersion of its own.
func TestGroupVersionNotPersisted(t *testing.T) {
	t.Parallel()
	backend := &fxstore.MemoryStore{}
	p := startPSStore(t, backend, nil)
	w := newWire(t)
	gvSetUp(t, p.srv, w.url, gvGroup(10, 1))
	np := gvWriter(2)
	np.DataSetWriterProperties = []*ua.KeyValuePair{{Key: &ua.QualifiedName{Name: "NotPersisted"}, Value: ua.MustVariant(true)}}
	add := func(rt *pubsub.PubSub) error {
		_, g := gvIDs(rt)
		_, err := rt.AddDataSetWriter(g, np)
		return err
	}
	require.NoError(t, p.srv.ChangePubSubConfiguration(add))
	v := gvOf(t, p.rt)
	require.Greater(t, v, uint32(10))
	w.wait(t, v, 1, 2)
	// Stored before it was published, with the layout of both.
	require.Equal(t, v, versionIn(p.stored(t)))
	require.NotNil(t, pubsub.StoredGroupLayout(storedGroup(t, p)))
	// Also with the namespaces at other indexes.
	p = p.restart(t, backend, []string{"urn:go-opcua:test:first"})
	one := gvOf(t, p.rt)
	require.Greater(t, one, v)
	require.Nil(t, p.rt.Configuration().Connections[0].WriterGroups[0].GroupProperties)
	w.wait(t, one, 1)
	require.Equal(t, one, versionIn(p.stored(t)))
	require.Nil(t, pubsub.StoredGroupLayout(storedGroup(t, p)))
	p = p.restart(t, backend, nil)
	require.Equal(t, one, gvOf(t, p.rt))
	require.NoError(t, p.srv.ChangePubSubConfiguration(add))
	require.Greater(t, gvOf(t, p.rt), one)
	w.resumes(t)
	w.oneLayout(t)
}

func storedGroup(t *testing.T, p *psStoreServer) *ua.WriterGroupDataType {
	t.Helper()
	return p.stored(t).Connections[0].WriterGroups[0]
}

// TestGroupVersionRestoredInParts: an application, or the owner of components,
// that brings back the DataSetWriters the store does not have before the server
// starts has the GroupVersion of the layout that was published.
func TestGroupVersionRestoredInParts(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	backend := &fxstore.MemoryStore{}
	p := startPSStore(t, backend, nil)
	w := newWire(t)
	gvSetUp(t, p.srv, w.url, gvGroup(10, 1))
	np := gvWriter(2)
	np.DataSetWriterProperties = []*ua.KeyValuePair{{Key: &ua.QualifiedName{Name: "NotPersisted"}, Value: ua.MustVariant(true)}}
	add := func(rt *pubsub.PubSub) error {
		_, g := gvIDs(rt)
		_, err := rt.AddDataSetWriter(g, np)
		return err
	}
	require.NoError(t, p.srv.ChangePubSubConfiguration(add))
	v := gvOf(t, p.rt)
	w.wait(t, v, 1, 2)
	version := p.storedVersion(t)
	before := storedGroup(t, p)

	// open is a server on the store that is not started.
	open := func() *psStoreServer {
		t.Helper()
		require.NoError(t, p.srv.Close())
		require.NoError(t, p.st.Close())
		st, err := pubsubstore.Open(ctx, backend, pubsubstore.Options{Owner: psOwner})
		require.NoError(t, err)
		cleanup.Register(t, func() { _ = st.Close() })
		srv, err := server.New(server.EndPoint("localhost", 0), server.InsecureNoSecurity(),
			server.EnableAuthMode(ua.UserTokenTypeAnonymous), server.WithPubSub(nil), server.WithPubSubStore(st))
		require.NoError(t, err)
		cleanup.Register(t, func() { _ = srv.Close() })
		return &psStoreServer{srv: srv, st: st, rt: srv.PubSub()}
	}
	p = open()
	require.NoError(t, p.srv.ChangePubSubConfiguration(add))
	require.Equal(t, before, storedGroup(t, p))
	require.NoError(t, p.srv.Start(ctx))
	require.Equal(t, v, gvOf(t, p.rt))
	w.resumes(t)
	require.Equal(t, before, storedGroup(t, p))

	// What the store writes before the start keeps the GroupVersion that was
	// published, whatever the layout is then: a crash does not lose it.
	p = open()
	require.NoError(t, p.srv.ChangePubSubConfiguration(func(rt *pubsub.PubSub) error {
		_, err := rt.AddConnection(psConn("other", 9))
		return err
	}))
	require.Equal(t, before, storedGroup(t, p))
	require.Equal(t, version, p.storedVersion(t), "that of what was published")
	p = open()
	require.NoError(t, p.srv.ChangePubSubConfiguration(add))
	require.NoError(t, p.srv.Start(ctx))
	require.Equal(t, v, gvOf(t, p.rt))

	// Of a group that was stored with all of its DataSetWriters.
	require.NoError(t, p.srv.ChangePubSubConfiguration(removeWriter(2)))
	v = gvOf(t, p.rt)
	w.wait(t, v, 1)
	require.Nil(t, pubsub.StoredGroupLayout(storedGroup(t, p)))
	p = open()
	require.NoError(t, p.srv.ChangePubSubConfiguration(add))
	require.Equal(t, v, versionIn(p.stored(t)))
	require.Equal(t, []byte{}, pubsub.StoredGroupLayout(storedGroup(t, p)))
	require.NoError(t, p.srv.Start(ctx))
	require.Greater(t, gvOf(t, p.rt), v)
	require.Equal(t, gvOf(t, p.rt), versionIn(p.stored(t)))
	w.wait(t, gvOf(t, p.rt), 1, 2)
	w.oneLayout(t)
}

// storedVersion is the ConfigurationVersion of the store.
func (p *psStoreServer) storedVersion(t *testing.T) uint32 {
	t.Helper()
	cfg, err := p.st.LoadPubSubConfiguration(context.Background(), p.uris())
	require.NoError(t, err)
	return cfg.ConfigurationVersion
}

// TestGroupVersionStoredAtStart: a restart whose layout is not the one that was
// published stores its GroupVersion before it publishes; until then, and after a
// crash, the store has the one before.
func TestGroupVersionStoredAtStart(t *testing.T) {
	t.Parallel()
	for _, crash := range []bool{false, true} {
		t.Run(fmt.Sprint("crash ", crash), func(t *testing.T) {
			t.Parallel()
			mem := &fxstore.MemoryStore{}
			f := storetest.NewFaulty(mem)
			p := startPSStore(t, f, nil)
			w := newWire(t)
			g := gvGroup(10, 1, 2)
			g.DataSetWriters[1].DataSetWriterProperties = []*ua.KeyValuePair{{Key: &ua.QualifiedName{Name: "NotPersisted"}, Value: ua.MustVariant(true)}}
			gvSetUp(t, p.srv, w.url, g)
			w.wait(t, 10, 1, 2)
			require.NoError(t, p.srv.Close())
			require.NoError(t, p.st.Close())
			fault := storetest.FailNotCommitted
			if crash {
				fault = storetest.FailLost
			}
			f.FailApply(fault)
			p = newPSStore(t, f, nil)
			require.ErrorIs(t, p.srv.Start(context.Background()), ua.StatusBadInternalError)
			w.quiet(t)
			require.Equal(t, uint32(10), gvOf(t, p.rt), "the last one that was published")
			if !crash {
				require.Equal(t, uint32(10), versionIn(p.stored(t)))
			}
			p = p.restart(t, mem, nil)
			v := gvOf(t, p.rt)
			require.Greater(t, v, uint32(10))
			w.wait(t, v, 1)
			require.Equal(t, v, versionIn(p.stored(t)))
			w.oneLayout(t)
		})
	}
}

// TestGroupVersionPropertyOfStore: what a client writes under the key of the
// store is not what the store reads.
func TestGroupVersionPropertyOfStore(t *testing.T) {
	t.Parallel()
	backend := &fxstore.MemoryStore{}
	p := startPSStore(t, backend, nil)
	w := newWire(t)
	gvSetUp(t, p.srv, w.url, pubsub.WithGroupLayout(gvGroup(10, 1), []byte("mine")))
	w.wait(t, 10, 1)
	require.Nil(t, pubsub.StoredGroupLayout(storedGroup(t, p)))
	p = p.restart(t, backend, nil)
	require.Equal(t, uint32(10), gvOf(t, p.rt))
}

// TestHoldPubSubConfiguration: the WriterGroups that are changed while
// HoldPubSubConfiguration holds them publish what they have at its end, once
// that is settled.
func TestHoldPubSubConfiguration(t *testing.T) {
	t.Parallel()
	srv, err := server.New(server.EndPoint("localhost", 0), server.InsecureNoSecurity())
	require.NoError(t, err)
	_, err = srv.HoldPubSubConfiguration()
	require.ErrorIs(t, err, ua.StatusBadNotSupported)
	require.NoError(t, srv.Close())
	srv, err = server.New(server.EndPoint("localhost", 0), server.InsecureNoSecurity(), server.WithPubSub(nil), server.WithPubSubStore(&gvStore{noLoad: true}))
	require.NoError(t, err)
	_, err = srv.HoldPubSubConfiguration()
	require.ErrorIs(t, err, storetest.ErrInjected)
	require.NoError(t, srv.Close())

	st, clk := &gvStore{}, newSettleClock()
	srv = startGVServer(t, st, clk.option())
	w, other := newWire(t), newWire(t)
	gvSetUp(t, srv, w.url, gvGroup(10, 1))
	g := gvGroup(20, 5)
	g.WriterGroupID = 8
	c := gvConn(other.url, g)
	c.Name = "other"
	require.NoError(t, srv.ChangePubSubConfiguration(func(rt *pubsub.PubSub) error {
		_, err := rt.AddConnection(c)
		return err
	}))
	w.wait(t, 10, 1)

	release, err := srv.HoldPubSubConfiguration()
	require.NoError(t, err)
	second, err := srv.HoldPubSubConfiguration()
	require.NoError(t, err)
	require.NoError(t, srv.ChangePubSubConfiguration(addWriter(2)))
	require.NoError(t, srv.ChangePubSubConfiguration(addWriter(3)))
	w.quiet(t)
	require.Equal(t, uint32(10), gvOf(t, srv.PubSub()))
	other.resumes(t)
	release(nil)
	release(nil) // nothing the second time
	w.quiet(t)
	require.NoError(t, srv.ChangePubSubConfiguration(removeWriter(2)))
	second(nil)
	v := gvOf(t, srv.PubSub())
	require.Greater(t, v, uint32(10))
	w.wait(t, v, 1, 3)
	require.NotContains(t, fmt.Sprint(w.all()), fmt.Sprint([]uint16{1, 2}))

	// Back to what was published: its GroupVersion.
	release, err = srv.HoldPubSubConfiguration()
	require.NoError(t, err)
	require.NoError(t, srv.ChangePubSubConfiguration(addWriter(2)))
	require.NoError(t, srv.ChangePubSubConfiguration(removeWriter(2)))
	release(nil)
	require.Equal(t, v, gvOf(t, srv.PubSub()))
	w.resumes(t)

	// Not settled yet.
	var settled atomic.Bool
	release, err = srv.HoldPubSubConfiguration()
	require.NoError(t, err)
	require.NoError(t, srv.ChangePubSubConfiguration(addWriter(2)))
	release(settled.Load)
	w.quiet(t)
	settled.Store(true)
	clk.eventually(t, func() bool { return gvOf(t, srv.PubSub()) > v })
	w.oneLayout(t)
}

// gvStore is a PubSubConfigurationStore in memory.
type gvStore struct {
	mu    sync.Mutex
	cfg   *ua.PubSubConfiguration2DataType
	fail  []error // of the next writes
	tries atomic.Int32
	// noLoad: the store cannot be loaded; keeps: it returns what was stored.
	noLoad, keeps bool
}

func (s *gvStore) LoadPubSubConfiguration(context.Context, []string) (*ua.PubSubConfiguration2DataType, error) {
	if s.noLoad {
		return nil, storetest.ErrInjected
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.keeps {
		return s.cfg, nil
	}
	return nil, nil
}

// stored returns the configuration and its ConfigurationVersion.
func (s *gvStore) stored() (*ua.PubSubConfigurationDataType, uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cfg == nil {
		return nil, 0
	}
	return configuration1(s.cfg), s.cfg.ConfigurationVersion
}

func (s *gvStore) StorePubSubConfiguration(_ context.Context, cfg *ua.PubSubConfiguration2DataType, _ []string) error {
	s.tries.Add(1)
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.fail) > 0 {
		err := s.fail[0]
		s.fail = s.fail[1:]
		return err
	}
	s.cfg = cfg
	return nil
}

func (s *gvStore) failWith(errs ...error) {
	s.mu.Lock()
	s.fail = errs
	s.mu.Unlock()
	s.tries.Store(0)
}

func startGVServer(t *testing.T, st server.PubSubConfigurationStore, opts ...server.Option) *server.Server {
	t.Helper()
	opts = append([]server.Option{server.EndPoint("localhost", 0), server.InsecureNoSecurity(), testutil.Encrypted(),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous), server.WithPubSub(nil)}, opts...)
	if st != nil {
		opts = append(opts, server.WithPubSubStore(st))
	}
	srv, err := server.New(opts...)
	require.NoError(t, err)
	require.NoError(t, srv.Start(context.Background()))
	cleanup.Register(t, func() { _ = srv.Close() })
	return srv
}

// TestGroupVersionUnknownOutcome: while it is not known whether the store has a
// change, which is undone, its WriterGroups do not publish.
func TestGroupVersionUnknownOutcome(t *testing.T) {
	t.Parallel()
	unknown := fmt.Errorf("disk: %w", server.ErrPubSubOutcomeUnknown)
	for name, c := range map[string]struct {
		fail []error
		// held: the store is not settled in the call; then settles it.
		held bool
		then func(t *testing.T, srv *server.Server, st *gvStore, clk settleClock)
	}{
		"at once": {fail: []error{unknown}},
		"later": {fail: []error{unknown, unknown, errors.New("still")}, held: true, then: func(t *testing.T, _ *server.Server, st *gvStore, clk settleClock) {
			clk.eventually(t, func() bool { return st.tries.Load() == 4 })
		}},
		"with the next change": {fail: []error{unknown, unknown}, held: true, then: func(t *testing.T, srv *server.Server, _ *gvStore, _ settleClock) {
			require.NoError(t, srv.ChangePubSubConfiguration(func(rt *pubsub.PubSub) error {
				_, err := rt.AddConnection(psConn("other", 9))
				return err
			}))
		}},
		"with PersistPubSubConfiguration": {fail: []error{unknown, unknown}, held: true, then: func(t *testing.T, srv *server.Server, _ *gvStore, _ settleClock) {
			require.NoError(t, srv.PersistPubSubConfiguration(context.Background()))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			st, clk := &gvStore{}, newSettleClock()
			srv := startGVServer(t, st, clk.option())
			w := newWire(t)
			gvSetUp(t, srv, w.url, gvGroup(10, 1))
			w.wait(t, 10, 1)
			before := srv.PubSub().Configuration()
			st.failWith(c.fail...)
			err := srv.ChangePubSubConfiguration(addWriter(2))
			require.ErrorIs(t, err, server.ErrPubSubOutcomeUnknown)
			require.ErrorIs(t, err, ua.StatusBadInternalError)
			requireConfig(t, before, srv.PubSub().Configuration())
			require.Equal(t, uint32(10), gvOf(t, srv.PubSub()))
			if c.held {
				w.quiet(t)
				c.then(t, srv, st, clk)
			}
			w.resumes(t)
			require.Equal(t, uint32(10), gvOf(t, srv.PubSub()))
			st.mu.Lock()
			require.Equal(t, uint32(10), versionIn(configuration1(st.cfg)))
			st.mu.Unlock()
			// A change of what does not publish is settled too.
			for tries, fail := range map[int32][]error{2: {unknown}, 3: {unknown, errors.New("still")}} {
				st.failWith(fail...)
				require.ErrorIs(t, srv.ChangePubSubConfiguration(func(rt *pubsub.PubSub) error {
					_, err := rt.AddConnection(psConn("X", 9))
					return err
				}), server.ErrPubSubOutcomeUnknown)
				w.resumes(t)
				clk.eventually(t, func() bool { return st.tries.Load() == tries })
				cfg, _ := st.stored()
				requireConfig(t, srv.PubSub().Configuration(), cfg)
			}
		})
	}
}

// TestGroupVersionCrash: a server that ends while the outcome of a write is
// unknown starts again with the configuration of the store, whichever it is,
// and its GroupVersion, which no other layout had.
func TestGroupVersionCrash(t *testing.T) {
	t.Parallel()
	for _, fault := range []storetest.Fault{storetest.FailLost, storetest.FailApplied} {
		t.Run(fmt.Sprint(fault), func(t *testing.T) {
			t.Parallel()
			mem := &fxstore.MemoryStore{}
			f := storetest.NewFaulty(mem)
			p := startPSStore(t, f, nil)
			w := newWire(t)
			gvSetUp(t, p.srv, w.url, gvGroup(10, 1))
			w.wait(t, 10, 1)
			f.FailApply(fault)
			f.FailLoadsWith(errors.New("no disk"))
			err := p.srv.ChangePubSubConfiguration(addWriter(2))
			require.ErrorIs(t, err, server.ErrPubSubOutcomeUnknown)
			w.quiet(t)
			p = p.restart(t, mem, nil)
			if fault == storetest.FailLost {
				require.Equal(t, uint32(10), gvOf(t, p.rt))
				w.resumes(t)
			} else {
				v := gvOf(t, p.rt)
				require.Greater(t, v, uint32(10))
				w.wait(t, v, 1, 2)
			}
			w.oneLayout(t)
		})
	}
}

// TestGroupVersionUnsettled: the WriterGroups of a change do not publish while
// the records of a hook are not settled.
func TestGroupVersionUnsettled(t *testing.T) {
	t.Parallel()
	clk := newSettleClock()
	srv := startGVServer(t, nil, clk.option())
	w := newWire(t)
	gvSetUp(t, srv, w.url, gvGroup(10, 1))
	w.wait(t, 10, 1)
	var settled atomic.Bool
	srv.SetPubSubConfigurationHook(&refusing{f: func(ch *server.PubSubChange) error {
		ch.Unsettled(settled.Load)
		return nil
	}})
	require.NoError(t, srv.ChangePubSubConfiguration(addWriter(2)))
	w.quiet(t)
	require.Equal(t, uint32(10), gvOf(t, srv.PubSub()))
	settled.Store(true)
	clk.eventually(t, func() bool { return gvOf(t, srv.PubSub()) > 10 })
	w.wait(t, gvOf(t, srv.PubSub()), 1, 2)
	// A hook that runs outside of a change of the server.
	(&server.PubSubChange{}).Unsettled(settled.Load)

	// Not after Close.
	settled.Store(false)
	require.NoError(t, srv.ChangePubSubConfiguration(addWriter(3)))
	require.NoError(t, srv.Close())
	require.NoError(t, srv.ChangePubSubConfiguration(removeWriter(3)))
}

// TestGroupVersionConcurrentUpdates: every GroupVersion on the wire is that of
// one layout, whatever changes it at the same time.
func TestGroupVersionConcurrentUpdates(t *testing.T) {
	t.Parallel()
	f := storetest.NewFaulty(&fxstore.MemoryStore{})
	p := startPSStore(t, f, nil)
	w := newWire(t)
	gvSetUp(t, p.srv, w.url, gvGroup(10, 1))
	w.wait(t, 10, 1)
	var wg sync.WaitGroup
	for x := uint16(2); x < 6; x++ {
		wg.Go(func() {
			for i := range 6 {
				if i%3 == int(x)%3 {
					f.FailApply(storetest.FailNotCommitted)
				}
				if p.srv.ChangePubSubConfiguration(addWriter(x)) == nil {
					time.Sleep(15 * time.Millisecond)
					for p.srv.ChangePubSubConfiguration(removeWriter(x)) != nil {
						continue
					}
				}
			}
		})
	}
	wg.Wait()
	f.FailApply()
	w.resumes(t)
	w.oneLayout(t)
	requireConfig(t, p.rt.Configuration(), p.stored(t))
}
