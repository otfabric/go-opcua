// SPDX-License-Identifier: MIT

package server

import (
	"math"
	"reflect"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

// TestScalarChanged: the comparison without reflection says what the general
// one does, and leaves other types to it.
func TestScalarChanged(t *testing.T) {
	nan := math.NaN()
	for _, pair := range [][2]any{
		{1.0, 1.0}, {1.0, 1.5}, {1.0, 4.0}, {nan, nan}, {nan, 1.0}, {math.Inf(1), math.Inf(1)}, {math.Inf(1), math.Inf(-1)},
		{float32(1), float32(1)}, {float32(1), float32(4)}, {float32(nan), float32(1)},
		{int32(math.MinInt32), int32(math.MaxInt32)}, {int32(-1), int32(0)}, {int32(5), int32(5)},
		{uint32(0), uint32(math.MaxUint32)}, {uint32(1), uint32(0)}, {uint32(5), uint32(5)},
		{true, false}, {true, true}, {"a", "b"}, {"a", "a"},
	} {
		for _, deadband := range []float64{0, 1, 2} {
			want := !reflect.DeepEqual(pair[0], pair[1])
			if isNumericType(ua.MustVariant(pair[0]).Type()) {
				want = numericChanged(reflect.ValueOf(pair[0]), reflect.ValueOf(pair[1]), deadband)
			}
			got, ok := scalarChanged(pair[0], pair[1], deadband)
			require.True(t, ok, "%v", pair)
			require.Equal(t, want, got, "%v %v", pair, deadband)
		}
	}
	for _, v := range []any{1.0, float32(1), int32(1), uint32(1), true, "a", int64(1), []float64{1}, nil} {
		_, ok := scalarChanged(v, []byte{1}, 0)
		require.False(t, ok)
	}
	// Dimensions make another value of the same elements.
	a, b := ua.MustVariant([][]float64{{1, 2}}), ua.MustVariant([][]float64{{1}, {2}})
	require.True(t, variantChanged(a, b, 0))
}

// TestVariantWeight: the weight of a scalar without reflection is that of the
// general way.
func TestVariantWeight(t *testing.T) {
	for _, v := range []any{1.0, float32(1), int64(1), uint64(1), int32(1), uint32(1), int16(1), uint16(1), int8(1), uint8(1), true,
		"", string(make([]byte, 1000)), []string{string(make([]byte, 1000))}, make([]float64, 100)} {
		require.Equal(t, int64(valueMemory(v, 0)/eventWeightBytes), variantWeight(ua.MustVariant(v)), "%T", v)
	}
	require.Zero(t, variantWeight(nil))
	require.Zero(t, valueWeight(nil))
}

// TestSameType: types of one name count as the same.
func TestSameType(t *testing.T) {
	require.True(t, sameType(1.0, 2.0))
	require.False(t, sameType(1.0, float32(1)))
	type x struct{}
	first := any(x{})
	{
		type x struct{ _ int }
		require.True(t, sameType(first, x{}))
	}
}

// TestGrantsLevel: an access level that is no Byte grants nothing.
func TestGrantsLevel(t *testing.T) {
	n := NewVariableNode(ua.NewStringNodeID(1, "x"), "x", int32(1))
	read := ua.AccessLevelTypeCurrentRead
	require.True(t, n.grantsLevel(ua.AttributeIDAccessLevel, read))
	n.setAttr(ua.AttributeIDAccessLevel, DataValueFromValue(uint32(1)))
	require.False(t, n.grantsLevel(ua.AttributeIDAccessLevel, read))
	require.False(t, n.access(read))
	delete(n.attr, ua.AttributeIDAccessLevel)
	require.True(t, n.grantsLevel(ua.AttributeIDAccessLevel, read))
}

// TestReadKept: the value is read at once only where that is what the general
// way reads.
func TestReadKept(t *testing.T) {
	f := newKeptFixture(t)
	read := func(item *MonitoredItem) (itemSample, bool) {
		p := itemSample{item: item, clientHandle: 7, filter: item.filter}
		ok := f.svc.readKept(&p)
		return p, ok
	}
	f.item.kept.Store(nil) // the announcement of the Permissions may have made one
	_, ok := read(f.item)
	require.False(t, ok, "no decision yet")
	f.set(f.node, int32(5))
	p, ok := read(f.item)
	require.True(t, ok)
	require.Equal(t, int32(5), p.dv.Value.Value())
	require.Same(t, p.dv, p.n.Value)
	require.EqualValues(t, 7, p.n.ClientHandle)
	require.NotSame(t, f.n.Value(), p.dv, "a copy")

	for name, mod := range map[string]func(*MonitoredItem){
		"no subscription": func(mi *MonitoredItem) { mi.Sub = nil },
		"IndexRange":      func(mi *MonitoredItem) { mi.indexRange = "0" },
		"exited":          func(mi *MonitoredItem) { mi.exited.Store(true) },
		"deadband that was not checked": func(mi *MonitoredItem) {
			mi.filter.unchecked = &ua.DataChangeFilter{}
		},
		"another Attribute": func(mi *MonitoredItem) { mi.Req.ItemToMonitor.AttributeID = ua.AttributeIDBrowseName },
	} {
		item := f.add(9, f.node, nil)
		require.Equal(t, ua.StatusOK, f.svc.itemAccess(item, accessOnPublish))
		mod(item)
		_, ok := read(item)
		require.False(t, ok, name)
	}

	// A value function of the application, and none at all.
	f.n.mu.Lock()
	f.n.appVal = true
	f.n.mu.Unlock()
	_, ok = read(f.item)
	require.False(t, ok)
	f.n.mu.Lock()
	f.n.appVal, f.n.sessionRoles = false, true
	f.n.mu.Unlock()
	_, ok = read(f.item)
	require.False(t, ok)
	f.n.mu.Lock()
	f.n.sessionRoles, f.n.val = false, nil
	f.n.mu.Unlock()
	_, ok = read(f.item)
	require.False(t, ok)

	f.sess.setRoles([]*ua.NodeID{ua.RoleAnonymous.NodeID()})
	require.Equal(t, ua.StatusBadUserAccessDenied, f.svc.itemAccess(f.item, accessOnPublish))
	_, ok = read(f.item)
	require.False(t, ok, "denied")
}

// TestChangeNotification_Panic: a value function that panics ends the call of
// ChangeNotification, as it always did. The items read before it have their
// samples and the others are not left as being read.
func TestChangeNotification_Panic(t *testing.T) {
	f := newSamplerFixture(t)
	node := f.node("rw_int32")
	first, second, third := f.add(1, node, nil), f.add(2, node, nil), f.add(3, node, nil)
	f.set(node, int32(1))
	f.drain()
	n := f.srv.Node(node)
	calls := 0
	n.mu.Lock()
	n.val = func() *ua.DataValue {
		if calls++; calls == 2 {
			panic("value")
		}
		return DataValueFromValue(int32(calls + 10))
	}
	n.mu.Unlock()
	require.PanicsWithValue(t, "value", func() { f.svc.ChangeNotification(node) })
	require.Equal(t, []any{int32(11)}, f.queued(first))
	require.Empty(t, f.queued(second))
	require.Empty(t, f.queued(third))
	for _, item := range []*MonitoredItem{first, second, third} {
		require.Zero(t, item.reading)
	}
	f.svc.ChangeNotification(node)
	require.Equal(t, []any{int32(14)}, f.queued(second))
}

// TestChangeNotification_OneTime: the samples that a change took together start
// the next sampling interval together.
func TestChangeNotification_OneTime(t *testing.T) {
	f := newSamplerFixture(t)
	node := f.node("rw_int32")
	hourly := func(mi *MonitoredItem) { mi.samplingInterval = time.Hour }
	first, second := f.add(1, node, hourly), f.add(2, node, hourly)
	f.set(node, int32(1))
	require.Equal(t, first.lastSampled, second.lastSampled)
	f.set(node, int32(2))
	require.Same(t, first.dueIn, second.dueIn)
	require.Len(t, f.svc.due.heap, 1)
}
