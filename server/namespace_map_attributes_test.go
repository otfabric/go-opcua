// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMapNamespace_ValueAndDataTypeByGoType(t *testing.T) {
	srv := newTestServer()
	ns := NewMapNamespace(srv, "map_types")

	tests := []struct {
		name     string
		value    any
		want     any
		dataType uint32
	}{
		{"string", "hello", "hello", id.String},
		{"int", int(7), int64(7), id.Int64},
		{"int32", int32(-2), int32(-2), id.Int32},
		{"float32", float32(1.5), float32(1.5), id.Float},
		{"float64", float64(2.5), float64(2.5), id.Double},
		{"bool", true, true, id.Boolean},
		{"uint16", uint16(9), uint16(9), id.UInt16},
		{"int64", int64(9), int64(9), id.Int64},
		{"null", nil, nil, id.BaseDataType},
		{"Variants", []*ua.Variant{ua.MustVariant(true)}, []*ua.Variant{ua.MustVariant(true)}, id.BaseDataType},
		{"bytes", []byte{1}, []byte{1}, id.ByteString},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ns.SetValue(tt.name, tt.value)
			nid := ua.NewStringNodeID(ns.ID(), tt.name)

			dv := ns.Attribute(nid, ua.AttributeIDValue)
			require.Equal(t, ua.StatusOK, dv.Status)
			require.NotZero(t, dv.EncodingMask&ua.DataValueValue)
			require.Equal(t, tt.want, dv.Value.Value())

			dv = ns.Attribute(nid, ua.AttributeIDDataType)
			require.Equal(t, ua.StatusOK, dv.Status)
			require.Equal(t, ua.NewNumericNodeID(0, tt.dataType).String(), dv.Value.NodeID().String())
		})
	}
}

func TestMapNamespace_FixedAttributes(t *testing.T) {
	srv := newTestServer()
	ns := NewMapNamespace(srv, "map_fixed")
	ns.SetValue("k", int32(1))
	nid := ua.NewStringNodeID(ns.ID(), "k")

	read := func(a ua.AttributeID) *ua.DataValue {
		dv := ns.Attribute(nid, a)
		require.NotNil(t, dv)
		require.Equal(t, ua.StatusOK, dv.Status, "attribute %v", a)
		require.NotZero(t, dv.EncodingMask&ua.DataValueValue)
		require.False(t, dv.ServerTimestamp.IsZero())
		return dv
	}

	assert.Equal(t, nid.String(), read(ua.AttributeIDNodeID).Value.NodeID().String())
	assert.Equal(t, "", read(ua.AttributeIDDescription).Value.LocalizedText().Text)
	assert.Equal(t, "k", read(ua.AttributeIDDisplayName).Value.LocalizedText().Text)
	assert.Equal(t, "k", read(ua.AttributeIDBrowseName).Value.QualifiedName().Name)
	assert.Equal(t, int32(ua.NodeClassVariable), read(ua.AttributeIDNodeClass).Value.Value())
	assert.Equal(t, byte(ua.AccessLevelTypeCurrentRead|ua.AccessLevelTypeCurrentWrite), read(ua.AttributeIDAccessLevel).Value.Value())
	// A Variable has no EventNotifier (Part 3 §5.6.2).
	en := ns.Attribute(nid, ua.AttributeIDEventNotifier)
	assert.Equal(t, ua.StatusBadAttributeIDInvalid, en.Status)
	assert.Nil(t, en.Value)
	assert.Equal(t, int32(-1), read(ua.AttributeIDValueRank).Value.Value())
	assert.Equal(t, []uint32{}, read(ua.AttributeIDArrayDimensions).Value.Value())

	// Attributes the map namespace does not model are reported as Bad, without a value.
	dv := ns.Attribute(nid, ua.AttributeIDInverseName)
	assert.Equal(t, ua.StatusBad, dv.Status)
	assert.Nil(t, dv.Value)

	// Reading the value of a key that was never set.
	dv = ns.Attribute(ua.NewStringNodeID(ns.ID(), "absent"), ua.AttributeIDValue)
	assert.Equal(t, ua.StatusBadNodeIDUnknown, dv.Status)
	assert.Nil(t, dv.Value)
}

func TestMapNamespace_ObjectsFolderAttributes(t *testing.T) {
	srv := newTestServer()
	ns := NewMapNamespace(srv, "map_objects")
	objects := ua.NewNumericNodeID(ns.ID(), id.ObjectsFolder)

	dv := ns.Attribute(objects, ua.AttributeIDNodeClass)
	require.NotNil(t, dv)
	require.Equal(t, int32(ua.NodeClassObject), dv.Value.Value())

	// The synthesized Objects folder has no Value attribute.
	dv = ns.Attribute(objects, ua.AttributeIDValue)
	require.Equal(t, ua.StatusBadAttributeIDInvalid, dv.Status)
	require.Nil(t, dv.Value)
}

func TestMapNamespace_SetAttributeNotifiesApplication(t *testing.T) {
	srv := newTestServer()
	ns := NewMapNamespace(srv, "map_notify")
	ns.SetValue("w", int32(1))
	nid := ua.NewStringNodeID(ns.ID(), "w")
	val := &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(int32(42))}

	// A buffered channel receives the key of the written value.
	ns.ExternalNotification = make(chan string, 1)
	require.Equal(t, ua.StatusOK, ns.SetAttribute(nid, ua.AttributeIDValue, val))
	require.Equal(t, int32(42), ns.GetValue("w"))
	select {
	case key := <-ns.ExternalNotification:
		require.Equal(t, "w", key)
	default:
		t.Fatal("no external notification was queued")
	}

	// With the buffer full the write still succeeds; the notification is dropped.
	ns.ExternalNotification <- "pending"
	val2 := &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(int32(43))}
	require.Equal(t, ua.StatusOK, ns.SetAttribute(nid, ua.AttributeIDValue, val2))
	require.Equal(t, int32(43), ns.GetValue("w"))
	require.Equal(t, "pending", <-ns.ExternalNotification)
	require.Empty(t, ns.ExternalNotification)

	// Writing an attribute other than Value leaves the data untouched.
	require.Equal(t, ua.StatusOK, ns.SetAttribute(nid, ua.AttributeIDDisplayName, val))
	require.Equal(t, int32(43), ns.GetValue("w"))
}

// TestMapNamespace_WriteType: the type of a key is that of its value, and "a
// Server shall return a Bad_TypeMismatch error if the data type of the written
// value is not the same type or subtype of the Attribute's DataType" (Part 4
// §5.11.4.2).
func TestMapNamespace_WriteType(t *testing.T) {
	srv := newTestServer()
	ns := NewMapNamespace(srv, "map_write")
	svc := &AttributeService{srv: srv}
	write := func(nid *ua.NodeID, rng string, v any) ua.StatusCode {
		resp, err := svc.Write(context.Background(), nil, &ua.WriteRequest{RequestHeader: reqHeader(),
			NodesToWrite: []*ua.WriteValue{{NodeID: nid, AttributeID: ua.AttributeIDValue, IndexRange: rng, Value: DataValueFromValue(v)}}}, 1)
		require.NoError(t, err)
		return resp.(*ua.WriteResponse).Results[0]
	}
	key := func(name string) *ua.NodeID { return ua.NewStringNodeID(ns.ID(), name) }
	typ := func(name string) (uint32, int32, []uint32) {
		return ns.Attribute(key(name), ua.AttributeIDDataType).Value.NodeID().IntID(),
			ns.Attribute(key(name), ua.AttributeIDValueRank).Value.Value().(int32),
			ns.Attribute(key(name), ua.AttributeIDArrayDimensions).Value.Value().([]uint32)
	}
	ok, bad := ua.StatusOK, ua.StatusBadTypeMismatch
	rp := ua.NewExtensionObject(&ua.RolePermissionType{RoleID: ua.RoleObserver.NodeID()})
	for _, x := range []struct {
		name     string
		current  any
		value    any
		want     ua.StatusCode
		dataType uint32
		rank     int32
	}{
		{"int", 1, int64(2), ok, id.Int64, -1},
		{"int, not Int32", 1, int32(2), bad, id.Int64, -1},
		{"the same", "a", "b", ok, id.String, -1},
		{"another", "a", 1.5, bad, id.String, -1},
		{"time", time.Unix(0, 0).UTC(), time.Unix(1, 0).UTC(), ok, id.DateTime, -1},
		{"no time", time.Unix(0, 0).UTC(), "now", bad, id.DateTime, -1},
		{"an array for a scalar", true, []bool{true}, bad, id.Boolean, -1},
		{"an array", []int32{1}, []int32{1, 2}, ok, id.Int32, 1},
		{"a scalar for an array", []int32{1}, int32(1), bad, id.Int32, 1},
		{"another array", []int32{1}, []uint32{1}, bad, id.Int32, 1},
		{"a matrix for an array", []int32{1}, [][]int32{{1}}, bad, id.Int32, 1},
		{"a matrix", [][]int32{{1}}, [][]int32{{1, 2}, {3, 4}}, ok, id.Int32, 2},
		{"a structure", rp, rp, ok, id.Structure, -1},
		{"no structure", rp, int32(1), bad, id.Structure, -1},
		{"Variants", []*ua.Variant{nil}, []string{"a"}, ok, id.BaseDataType, 1},
		{"not an array of Variants", []*ua.Variant{nil}, "a", bad, id.BaseDataType, 1},
		{"a ByteString", []byte{1}, []byte{2}, ok, id.ByteString, -1},
		{"Bytes for a ByteString", []byte{1}, ua.ByteArray{2}, bad, id.ByteString, -1},
		{"not a ByteString", []byte{1}, "a", bad, id.ByteString, -1},
	} {
		ns.SetValue(x.name, x.current)
		dt, rank, dims := typ(x.name)
		require.Equal(t, x.dataType, dt, x.name)
		require.Equal(t, x.rank, rank, x.name)
		require.Len(t, dims, max(0, int(x.rank)), x.name)
		require.Equal(t, x.want, write(key(x.name), "", x.value), x.name)
		stored := x.current
		if x.want == ok {
			stored = x.value
		}
		require.Equal(t, stored, ns.GetValue(x.name), x.name)
		if x.name != "Variants" {
			dt, rank, _ = typ(x.name)
			require.Equal(t, x.dataType, dt, "%s: the type stays", x.name)
			require.Equal(t, x.rank, rank, x.name)
		}
	}

	// A ByteString is an array of Byte.
	ns.SetValue("bytes", ua.ByteArray{1, 2})
	require.Equal(t, ok, write(key("bytes"), "", []byte{3, 4, 5}))
	require.Equal(t, ua.ByteArray{3, 4, 5}, ns.GetValue("bytes"))

	// A part of an array.
	require.Equal(t, ok, write(key("an array"), "1", []int32{7}))
	require.Equal(t, bad, write(key("an array"), "1", []string{"a"}))
	require.Equal(t, []int32{1, 7}, ns.GetValue("an array"))

	// A null value has no type; the key keeps its own.
	require.Equal(t, ok, write(key("int"), "", nil))
	require.Nil(t, ns.GetValue("int"))
	require.Equal(t, ok, write(key("int"), "", nil))
	dt, _, _ := typ("int")
	require.EqualValues(t, id.Int64, dt)
	require.Equal(t, bad, write(key("int"), "", "a"))
	require.Equal(t, ok, write(key("int"), "", int64(3)))
	// The application may give it another one, or none.
	require.Equal(t, ok, write(key("int"), "", nil))
	ns.SetValue("int", nil)
	_, rank, _ := typ("int")
	require.Equal(t, valueRankAny, rank)
	require.Equal(t, ok, write(key("int"), "", []string{"a"}))
	ns.SetValue("no OPC UA type", struct{}{})
	dt, _, _ = typ("no OPC UA type")
	require.EqualValues(t, id.BaseDataType, dt)

	// A Write adds no keys.
	n := len(ns.Data)
	require.Equal(t, ua.StatusBadNodeIDUnknown, write(key("none"), "", int32(1)))
	require.Equal(t, ua.StatusBadNodeIDUnknown, write(ua.NewNumericNodeID(ns.ID(), 7), "", int32(1)))
	require.Equal(t, ua.StatusBadAttributeIDInvalid, write(ua.NewNumericNodeID(ns.ID(), id.ObjectsFolder), "", int32(1)))
	require.Len(t, ns.Data, n)
}
