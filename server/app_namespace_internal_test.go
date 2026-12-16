// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"log/slog"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/callback"
	"github.com/otfabric/go-opcua/internal/goid"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
)

// testSpace is a NameSpace of the application that records the goroutines
// it is called on and, by mode, blocks, panics or ends its goroutine.
type testSpace struct {
	mode    atomic.Value // "", "block", "panic", "exit"
	release chan struct{}
	mu      sync.Mutex
	on      []uint64
	id      atomic.Uint32
}

func newTestSpace() *testSpace {
	t := &testSpace{release: make(chan struct{})}
	t.mode.Store("")
	return t
}

func (t *testSpace) act() {
	t.mu.Lock()
	t.on = append(t.on, goid.ID())
	t.mu.Unlock()
	switch t.mode.Load().(string) {
	case "block":
		<-t.release
	case "panic":
		panic("namespace")
	case "exit":
		runtime.Goexit()
	}
}

func (t *testSpace) goroutines() []uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]uint64(nil), t.on...)
}

func (t *testSpace) Name() string                        { t.act(); return "urn:test:space" }
func (t *testSpace) AddNode(n *Node) *Node               { t.act(); return n }
func (t *testSpace) DeleteNode(*ua.NodeID) ua.StatusCode { t.act(); return ua.StatusOK }
func (t *testSpace) Node(id *ua.NodeID) *Node            { t.act(); return NewFolderNode(id, "n") }
func (t *testSpace) Objects() *Node {
	t.act()
	return NewFolderNode(ua.NewStringNodeID(uint16(t.id.Load()), "o"), "o")
}
func (t *testSpace) Root() *Node {
	t.act()
	return NewFolderNode(ua.NewStringNodeID(uint16(t.id.Load()), "r"), "r")
}
func (t *testSpace) Browse(*ua.BrowseDescription) *ua.BrowseResult {
	t.act()
	return &ua.BrowseResult{StatusCode: ua.StatusOK}
}
func (t *testSpace) ID() uint16      { t.act(); return uint16(t.id.Load()) }
func (t *testSpace) SetID(id uint16) { t.act(); t.id.Store(uint32(id)) }
func (t *testSpace) Attribute(*ua.NodeID, ua.AttributeID) *ua.DataValue {
	t.act()
	return DataValueFromValue(int32(1))
}
func (t *testSpace) SetAttribute(*ua.NodeID, ua.AttributeID, *ua.DataValue) ua.StatusCode {
	t.act()
	return ua.StatusOK
}

// TestAppSpace: the library asks a NameSpace of the application through an
// appSpace, on a goroutine of the data executor; the application gets its
// own NameSpace back from Namespace; a request asks it itself, without its
// lock.
func TestAppSpace(t *testing.T) {
	s := newTestServer()
	cleanup.Register(t, func() { s.closeDataCalls(context.Background()) })
	ts := newTestSpace()
	idx := s.AddNamespace(ts)
	got, err := s.Namespace(idx)
	require.NoError(t, err)
	require.Same(t, ts, got.(*testSpace), "the application's own")
	sp, err := s.space(idx)
	require.NoError(t, err)
	a, ok := sp.(appSpace)
	require.True(t, ok)
	require.Same(t, ts, a.ns.(*testSpace))
	require.False(t, ownNamespace(sp))
	_, err = s.space(len(s.spaceList()))
	require.Error(t, err)

	nid := ua.NewStringNodeID(uint16(idx), "x")
	me := goid.ID()
	require.NotNil(t, s.Node(nid))
	require.Equal(t, "urn:test:space", sp.Name())
	require.NotNil(t, sp.AddNode(NewFolderNode(nid, "x")))
	require.Equal(t, ua.StatusOK, sp.DeleteNode(nid))
	require.NotNil(t, sp.Objects())
	require.NotNil(t, sp.Root())
	require.Equal(t, ua.StatusOK, sp.Browse(&ua.BrowseDescription{NodeID: nid}).StatusCode)
	require.Equal(t, uint16(idx), sp.ID())
	sp.SetID(uint16(idx))
	require.Equal(t, int32(1), sp.Attribute(nid, ua.AttributeIDValue).Value.Value())
	require.Equal(t, ua.StatusOK, sp.SetAttribute(nid, ua.AttributeIDValue, DataValueFromValue(int32(2))))
	for _, g := range ts.goroutines() {
		require.NotEqual(t, me, g, "never on the caller's goroutine")
	}

	// A request with its lock asks the NameSpace itself, outside the lock.
	ctx := context.WithValue(context.Background(), serviceLockKey{}, &serviceLock{})
	rs, ok := inRequest(ctx, sp).(requestSpace)
	require.True(t, ok)
	require.Same(t, ts, rs.NameSpace.(*testSpace))
	require.Equal(t, sp, inRequest(context.Background(), sp), "without a lock")
}

// TestAppSpaceFailures: a NameSpace of the application that does not
// answer in time, panics or ends its goroutine fails the call.
func TestAppSpaceFailures(t *testing.T) {
	old := appSpaceLimit
	appSpaceLimit = 50 * time.Millisecond
	cleanup.Register(t, func() { appSpaceLimit = old })
	s := newTestServer()
	cleanup.Register(t, func() { s.closeDataCalls(context.Background()) })
	ts := newTestSpace()
	idx := s.AddNamespace(ts)
	sp, err := s.space(idx)
	require.NoError(t, err)
	require.Equal(t, "urn:test:space", sp.Name(), "given when it was added")
	sp = appSpace{ns: ts, s: s, res: "namespace " + strconv.Itoa(idx)} // asked
	nid := ua.NewStringNodeID(uint16(idx), "x")
	for mode, want := range map[string]ua.StatusCode{"block": ua.StatusBadTimeout, "panic": ua.StatusBadInternalError, "exit": ua.StatusBadInternalError} {
		t.Run(mode, func(t *testing.T) {
			ts.mode.Store(mode)
			defer ts.mode.Store("")
			require.Nil(t, s.Node(nid))
			require.Nil(t, sp.AddNode(NewFolderNode(nid, "x")))
			require.Nil(t, sp.Objects())
			require.Nil(t, sp.Root())
			require.Empty(t, sp.Name())
			require.Zero(t, sp.ID())
			sp.SetID(1)
			require.Equal(t, want, sp.DeleteNode(nid))
			require.Equal(t, want, sp.Browse(&ua.BrowseDescription{NodeID: nid}).StatusCode)
			require.Equal(t, want, sp.Attribute(nid, ua.AttributeIDValue).Status)
			require.Equal(t, want, sp.SetAttribute(nid, ua.AttributeIDValue, DataValueFromValue(int32(2))))
		})
	}
	close(ts.release)
	// A closed executor is made again.
	s.closeDataCalls(context.Background())
	require.NotNil(t, s.Node(nid))
}

// syncBuffer is a log the goroutines of the server may write to.
type syncBuffer struct {
	mu sync.Mutex
	b  []byte
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.b = append(b.b, p...)
	return len(p), nil
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.b)
}

func logTo(s *Server) *syncBuffer {
	b := &syncBuffer{}
	s.cfg.logger = callback.NewLogger(slog.New(callback.SyncHandler{Handler: slog.NewTextHandler(b, nil)}))
	return b
}

// TestAddNamespaceFails: a NameSpace of the application that does not
// answer, panics or ends its goroutine when it is added is not added, and
// the next addition is made.
func TestAddNamespaceFails(t *testing.T) {
	old := appSpaceLimit
	appSpaceLimit = 50 * time.Millisecond
	cleanup.Register(t, func() { appSpaceLimit = old })
	s := newTestServer()
	cleanup.Register(t, func() { s.closeDataCalls(context.Background()) })
	for _, mode := range []string{"block", "panic", "exit"} {
		ts := newTestSpace()
		ts.mode.Store(mode)
		n := len(s.NamespaceURIs())
		require.Equal(t, -1, s.AddNamespace(ts), mode)
		require.Len(t, s.NamespaceURIs(), n, mode)
		close(ts.release)
	}
	ok := newTestSpace()
	idx := s.AddNamespace(ok)
	require.Positive(t, idx, "the additions after the failures are made")
	// Its name and index are those it gave, without a call.
	ok.mode.Store("panic")
	sp, err := s.space(idx)
	require.NoError(t, err)
	require.Equal(t, "urn:test:space", sp.Name())
	require.Equal(t, uint16(idx), sp.ID())
}

// TestAppSpaceSlots: a call that finds no free call of its NameSpace waits
// for one at most the limit; a closed executor refuses; the warnings are
// logged at most once a second.
func TestAppSpaceSlots(t *testing.T) {
	old := appSpaceLimit
	appSpaceLimit = 50 * time.Millisecond
	cleanup.Register(t, func() { appSpaceLimit = old })
	s := newTestServer()
	log := logTo(s)
	cleanup.Register(t, func() { s.closeDataCalls(context.Background()) })
	ts := newTestSpace()
	idx := s.AddNamespace(ts)
	sp, _ := s.space(idx)
	a := sp.(appSpace)
	nid := ua.NewStringNodeID(uint16(idx), "x")

	// The calls of the NameSpace are taken: the next waits, then fails.
	slots := s.spaceSlots(a.res)
	for range appSpacePerResource {
		slots <- struct{}{}
	}
	require.Equal(t, ua.StatusBadTimeout, sp.SetAttribute(nid, ua.AttributeIDValue, DataValueFromValue(int32(1))))
	require.Nil(t, sp.Node(nid))
	for range appSpacePerResource {
		<-slots
	}
	require.Equal(t, 1, strings.Count(log.String(), "has no free call"), "once a second")

	// A slot is given back by a call that ran, and by one that did not.
	require.NotNil(t, sp.Node(nid))
	s.callsClosed.Store(true)
	require.Equal(t, ua.StatusBadResourceUnavailable, sp.DeleteNode(nid))
	s.callsClosed.Store(false)
	require.Empty(t, slots, "no call holds a slot")
}

// TestBoundedValuePanicLogged: a value function of a node of the server
// that panics is logged with its stack by the server.
func TestBoundedValuePanicLogged(t *testing.T) {
	s := newTestServer()
	log := logTo(s)
	ns := NewNodeNameSpace(s, "urn:test:panic")
	n := ns.AddNewVariableStringNode("p", ValueFunc(func() *ua.DataValue { panic("value bug") }))
	require.Equal(t, ua.StatusBadInternalError, n.Value().Status)
	require.Contains(t, log.String(), "recovered from panic while calling a value function")
	require.Contains(t, log.String(), "value bug")
}

// TestSlotCall: a call given up on before it started gives its slot back
// and does not run; one that started keeps it until it returns.
func TestSlotCall(t *testing.T) {
	slots := make(chan struct{}, 1)
	slots <- struct{}{}
	c := &slotCall{slots: slots}
	c.giveUp()
	require.Empty(t, slots)
	ran := false
	c.run(func() { ran = true })
	require.False(t, ran, "given up on")

	slots <- struct{}{}
	c = &slotCall{slots: slots}
	c.run(func() {
		c.giveUp() // the caller gave up while it ran
		require.Len(t, slots, 1, "held while it runs")
	})
	require.Empty(t, slots)
	require.Nil(t, (&Server{}).spaceOf(nil, 1))
}
