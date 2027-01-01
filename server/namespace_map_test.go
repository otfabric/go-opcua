// SPDX-License-Identifier: MIT

package server

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMapNamespace_GetSetValue(t *testing.T) {
	srv := newTestServer()
	ns := NewMapNamespace(srv, "map_ns")

	ns.SetValue("key1", int32(42))
	assert.Equal(t, int32(42), ns.GetValue("key1"))

	ns.SetValue("key1", int32(99))
	assert.Equal(t, int32(99), ns.GetValue("key1"))
}

func TestMapNamespace_Attribute(t *testing.T) {
	srv := newTestServer()
	ns := NewMapNamespace(srv, "map_ns")
	ns.SetValue("temp", float64(21.5))

	t.Run("read value", func(t *testing.T) {
		dv := ns.Attribute(ua.NewStringNodeID(ns.ID(), "temp"), ua.AttributeIDValue)
		assert.Equal(t, float64(21.5), dv.Value.Value())
	})

	t.Run("read browse name", func(t *testing.T) {
		dv := ns.Attribute(ua.NewStringNodeID(ns.ID(), "temp"), ua.AttributeIDBrowseName)
		qn, ok := dv.Value.Value().(*ua.QualifiedName)
		require.True(t, ok)
		assert.Equal(t, "temp", qn.Name)
	})

	t.Run("read node class", func(t *testing.T) {
		dv := ns.Attribute(ua.NewStringNodeID(ns.ID(), "temp"), ua.AttributeIDNodeClass)
		assert.Equal(t, int32(ua.NodeClassVariable), dv.Value.Value())
	})

	t.Run("read display name", func(t *testing.T) {
		dv := ns.Attribute(ua.NewStringNodeID(ns.ID(), "temp"), ua.AttributeIDDisplayName)
		lt, ok := dv.Value.Value().(*ua.LocalizedText)
		require.True(t, ok)
		assert.Equal(t, "temp", lt.Text)
	})

	// The Mandatory Attributes of a Variable (Part 3 §5.6.2), AccessLevelEx
	// with the AccessLevel as its first 8 bits (§8.58).
	t.Run("read access levels and historizing", func(t *testing.T) {
		nid := ua.NewStringNodeID(ns.ID(), "temp")
		rw := byte(ua.AccessLevelTypeCurrentRead | ua.AccessLevelTypeCurrentWrite)
		assert.Equal(t, rw, ns.Attribute(nid, ua.AttributeIDAccessLevel).Value.Value())
		assert.Equal(t, rw, ns.Attribute(nid, ua.AttributeIDUserAccessLevel).Value.Value())
		assert.Equal(t, uint32(rw), ns.Attribute(nid, ua.AttributeIDAccessLevelEx).Value.Value())
		assert.Equal(t, false, ns.Attribute(nid, ua.AttributeIDHistorizing).Value.Value())
	})

	t.Run("unknown key returns StatusBadNodeIDUnknown", func(t *testing.T) {
		dv := ns.Attribute(ua.NewStringNodeID(ns.ID(), "missing"), ua.AttributeIDValue)
		assert.Equal(t, ua.StatusBadNodeIDUnknown, dv.Status)
	})
}

func TestMapNamespace_SetAttribute(t *testing.T) {
	srv := newTestServer()
	ns := NewMapNamespace(srv, "map_ns")
	ns.SetValue("writable", int32(1))

	sc := ns.SetAttribute(
		ua.NewStringNodeID(ns.ID(), "writable"),
		ua.AttributeIDValue,
		&ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(int32(42))},
	)
	assert.Equal(t, ua.StatusOK, sc)
	assert.Equal(t, int32(42), ns.GetValue("writable"))
}

func TestMapNamespace_TypeMapping(t *testing.T) {
	srv := newTestServer()
	ns := NewMapNamespace(srv, "map_ns")

	tests := []struct {
		name  string
		value any
	}{
		{"string", "hello"},
		{"int", int(1)},
		{"int32", int32(2)},
		{"float32", float32(1.5)},
		{"float64", float64(2.5)},
		{"bool", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key := "type_" + tt.name
			ns.SetValue(key, tt.value)
			dv := ns.Attribute(ua.NewStringNodeID(ns.ID(), key), ua.AttributeIDValue)
			assert.NotNil(t, dv.Value)
		})
	}
}

func TestMapNamespace_Browse(t *testing.T) {
	srv := newTestServer()
	ns := NewMapNamespace(srv, "map_ns")
	ns.SetValue("a", int32(1))
	ns.SetValue("b", int32(2))

	root := ns.Browse(&ua.BrowseDescription{
		NodeID:          ua.NewNumericNodeID(0, id.RootFolder),
		BrowseDirection: ua.BrowseDirectionForward,
		ResultMask:      uint32(ua.BrowseResultMaskAll),
	})
	require.Equal(t, ua.StatusGood, root.StatusCode)
	requireTypeRef(t, root.References[0], id.FolderType, ua.NodeClassObjectType)
	require.Len(t, root.References, 2)
	require.Equal(t, ua.NewNumericNodeID(0, id.Organizes), root.References[1].ReferenceTypeID)
	require.Equal(t, ua.NewNumericExpandedNodeID(0, id.FolderType), root.References[1].TypeDefinition)

	objects := ns.Browse(&ua.BrowseDescription{
		NodeID:          ua.NewNumericNodeID(0, id.ObjectsFolder),
		BrowseDirection: ua.BrowseDirectionForward,
		ResultMask:      uint32(ua.BrowseResultMaskAll),
	})
	require.Equal(t, ua.StatusGood, objects.StatusCode)
	require.Len(t, objects.References, 3)
	requireTypeRef(t, objects.References[0], id.FolderType, ua.NodeClassObjectType)
	for _, r := range objects.References[1:] {
		require.Equal(t, ua.NewNumericExpandedNodeID(0, id.BaseDataVariableType), r.TypeDefinition)
	}

	key := ns.Browse(&ua.BrowseDescription{
		NodeID:          ua.NewStringNodeID(ns.ID(), "a"),
		BrowseDirection: ua.BrowseDirectionForward,
		ResultMask:      uint32(ua.BrowseResultMaskAll),
	})
	require.Len(t, key.References, 1)
	requireTypeRef(t, key.References[0], id.BaseDataVariableType, ua.NodeClassVariableType)

	unknown := ns.Browse(&ua.BrowseDescription{
		NodeID:          ua.NewNumericNodeID(0, 9999),
		BrowseDirection: ua.BrowseDirectionForward,
	})
	require.Equal(t, ua.StatusBadNodeIDUnknown, unknown.StatusCode)
	require.Empty(t, unknown.References)
}

// requireTypeRef checks the HasTypeDefinition Reference of an Object (Part 3
// §5.5.1) or a Variable (§5.6.2).
func requireTypeRef(t *testing.T, r *ua.ReferenceDescription, typ uint32, class ua.NodeClass) {
	t.Helper()
	require.Equal(t, ua.NewNumericNodeID(0, id.HasTypeDefinition), r.ReferenceTypeID)
	require.True(t, r.IsForward)
	require.Equal(t, ua.NewNumericExpandedNodeID(0, typ).String(), r.NodeID.String())
	require.Equal(t, class, r.NodeClass)
}

func TestMapNamespace_Name(t *testing.T) {
	srv := newTestServer()
	ns := NewMapNamespace(srv, "my_map")
	assert.Equal(t, "my_map", ns.Name())
}

func TestMapNamespace_ObjectsRootAndDelete(t *testing.T) {
	srv := newTestServer()
	ns := NewMapNamespace(srv, "my_map")

	obj := ns.Objects()
	require.NotNil(t, obj)
	require.NotNil(t, ns.Root())
	require.Same(t, obj, ns.AddNode(obj))

	nid := ua.NewStringNodeID(ns.ID(), "missing")
	require.Equal(t, ua.StatusBadNodeIDUnknown, ns.DeleteNode(nid))
	require.Nil(t, ns.Node(nid))
}

func TestMapNamespace_Attribute_NumericIDs(t *testing.T) {
	srv := newTestServer()
	ns := NewMapNamespace(srv, "map_ns_numeric")

	// The Objects and Root Objects have the Attributes of the Object NodeClass
	// (Part 3 §5.5.1).
	for _, n := range []*Node{ns.Objects(), ns.Root()} {
		for a, want := range map[ua.AttributeID]any{
			ua.AttributeIDNodeClass:     int32(ua.NodeClassObject),
			ua.AttributeIDBrowseName:    n.BrowseName(),
			ua.AttributeIDDisplayName:   n.DisplayName(),
			ua.AttributeIDDescription:   &ua.LocalizedText{},
			ua.AttributeIDEventNotifier: byte(0),
			ua.AttributeIDNodeID:        n.ID(),
		} {
			dv := ns.Attribute(n.ID(), a)
			require.Equal(t, ua.StatusOK, dv.Status, "%v %v", n.ID(), a)
			require.Equal(t, want, dv.Value.Value(), "%v %v", n.ID(), a)
		}
		require.Equal(t, ua.StatusBadAttributeIDInvalid, ns.Attribute(n.ID(), ua.AttributeIDValue).Status)
	}

	// A numeric NodeId that is not in the AddressSpace (Part 4 Table 179).
	unknownNumID := ua.NewNumericNodeID(0, 9999)
	require.Equal(t, ua.StatusBadNodeIDUnknown, ns.Attribute(unknownNumID, ua.AttributeIDValue).Status)
}

func TestMapNamespace_Attribute_NodeID(t *testing.T) {
	srv := newTestServer()
	ns := NewMapNamespace(srv, "map_ns2")
	ns.SetValue("n", int32(7))
	nid := ua.NewStringNodeID(ns.ID(), "n")

	// NodeID attribute
	dv := ns.Attribute(nid, ua.AttributeIDNodeID)
	require.Equal(t, ua.StatusOK, dv.Status)
}

// TestMapNamespace_Concurrent: the Attributes and Browse read Data under its
// lock, and so does the sample of a monitored item, which SetValue and a Write
// cause (run with -race).
func TestMapNamespace_Concurrent(t *testing.T) {
	f := newSamplerFixture(t)
	ns := NewMapNamespace(f.srv, "map_ns")
	ns.SetValue("k", int32(0))
	nid := ua.NewStringNodeID(ns.ID(), "k")
	item := f.add(1, nid, nil)
	var wg sync.WaitGroup
	for _, work := range []func(i int){
		func(i int) { ns.SetValue("k", int32(i)) },
		func(i int) { ns.SetValue("other", int32(i)) },
		func(i int) { _ = ns.SetAttribute(nid, ua.AttributeIDValue, DataValueFromValue(int32(i))) },
		func(int) { _ = ns.Attribute(nid, ua.AttributeIDValue) },
		func(int) { _ = ns.Attribute(nid, ua.AttributeIDDataType) },
		func(int) {
			_ = ns.Browse(&ua.BrowseDescription{NodeID: ua.NewNumericNodeID(ns.ID(), id.ObjectsFolder), ResultMask: uint32(ua.BrowseResultMaskAll)})
		},
	} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 100 {
				work(i)
			}
		}()
	}
	wg.Wait()
	ns.SetValue("k", int32(1000))
	require.Eventually(t, func() bool {
		got := f.queued(item)
		return len(got) > 0 && got[len(got)-1] == int32(1000)
	}, 5*time.Second, time.Millisecond)
}

// TestMapNamespace_ChangeNotificationLocked: ChangeNotification with Mu locked,
// as the map_server example calls it, announces the value that the keys have
// when it is unlocked.
func TestMapNamespace_ChangeNotificationLocked(t *testing.T) {
	f := newSamplerFixture(t)
	ns := NewMapNamespace(f.srv, "map_ns")
	ns.SetValue("a", int32(0))
	ns.SetValue("b", int32(0))
	a := f.add(1, ua.NewStringNodeID(ns.ID(), "a"), nil)
	b := f.add(2, ua.NewStringNodeID(ns.ID(), "b"), nil)

	ns.Mu.Lock()
	for i := int32(1); i <= 3; i++ {
		ns.Data["a"], ns.Data["b"] = i, i*10
		ns.ChangeNotification("a")
		ns.ChangeNotification("b")
	}
	ns.Mu.Unlock()
	require.Eventually(t, func() bool {
		qa, qb := f.queued(a), f.queued(b)
		return len(qa) > 0 && qa[len(qa)-1] == int32(3) && len(qb) > 0 && qb[len(qb)-1] == int32(30)
	}, 5*time.Second, time.Millisecond)

	// The announcements end, and begin again.
	idle := func() bool {
		ns.laterMu.Lock()
		defer ns.laterMu.Unlock()
		return !ns.announces
	}
	require.Eventually(t, idle, 5*time.Second, time.Millisecond)
	ns.Mu.Lock()
	ns.Data["a"] = int32(4)
	ns.ChangeNotification("a")
	ns.Mu.Unlock()
	require.Eventually(t, func() bool {
		q := f.queued(a)
		return q[len(q)-1] == int32(4)
	}, 5*time.Second, time.Millisecond)
	require.Eventually(t, idle, 5*time.Second, time.Millisecond)
}

// TestMapNamespace_AnnouncePanic: a panic while a change is announced does not
// end the process.
func TestMapNamespace_AnnouncePanic(t *testing.T) {
	f := newSamplerFixture(t)
	var armed atomic.Bool
	f.srv.cfg.testStop = func(what string, _ *ua.NodeID) {
		if armed.Load() {
			panic(what)
		}
	}
	ns := NewMapNamespace(f.srv, "map_ns")
	ns.SetValue("k", int32(0))
	nid := ua.NewStringNodeID(ns.ID(), "k")
	f.add(1, nid, nil)
	armed.Store(true)
	require.Panics(t, func() { f.srv.changeNotification(nid) })
	require.NotPanics(t, func() { ns.announceNode(nid) })
}

// TestNamespaceObjects_NoDataType: the Attributes of an Object have no DataType
// (Part 3 §5.5.1).
func TestNamespaceObjects_NoDataType(t *testing.T) {
	srv := newTestServer()
	for _, ns := range []NameSpace{NewNodeNameSpace(srv, "urn:node"), NewMapNamespace(srv, "urn:map")} {
		_, err := ns.Objects().Attribute(ua.AttributeIDDataType)
		require.ErrorIs(t, err, ua.StatusBadAttributeIDInvalid, "%T", ns)
	}
}

// A value of a Go type that has no built-in type is a configuration error of
// the application: Bad_InternalError (Part 4 Table 179), and no panic.
func TestMapNamespace_UnsupportedType(t *testing.T) {
	srv := newTestServer()
	ns := NewMapNamespace(srv, "map_ns")
	ns.SetValue("bad", struct{ A int }{1})
	ns.SetValue("chan", make(chan int))

	for _, key := range []string{"bad", "chan"} {
		dv := ns.Attribute(ua.NewStringNodeID(ns.ID(), key), ua.AttributeIDValue)
		require.Equal(t, ua.StatusBadInternalError, dv.Status)
		require.Nil(t, dv.Value)
		require.True(t, dv.Has(ua.DataValueStatusCode))
		require.False(t, dv.Has(ua.DataValueValue))
	}
}
