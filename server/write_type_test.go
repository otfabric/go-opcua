// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// typedServer is a server with Variables of given DataTypes and ValueRanks.
type typedServer struct {
	t   *testing.T
	srv *Server
	ns  *NodeNameSpace
	svc *AttributeService
}

func newTypedServer(t *testing.T) *typedServer {
	srv := newTestServer()
	ns, _ := addTestNamespace(srv)
	return &typedServer{t: t, srv: srv, ns: ns, svc: &AttributeService{srv: srv}}
}

func (s *typedServer) variable(name string, dataType *ua.NodeID, rank int32, v any) *Node {
	s.t.Helper()
	n := s.ns.AddNewVariableStringNode(name, v)
	require.NoError(s.t, n.SetAttribute(ua.AttributeIDDataType, DataValueFromValue(dataType)))
	require.NoError(s.t, n.SetAttribute(ua.AttributeIDValueRank, DataValueFromValue(rank)))
	return n
}

func (s *typedServer) writeAt(n *Node, indexRange string, v any) ua.StatusCode {
	s.t.Helper()
	resp, err := s.svc.Write(context.Background(), nil, &ua.WriteRequest{
		RequestHeader: &ua.RequestHeader{},
		NodesToWrite: []*ua.WriteValue{{NodeID: n.ID(), AttributeID: ua.AttributeIDValue, IndexRange: indexRange,
			Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(v)}}},
	}, 1)
	require.NoError(s.t, err)
	return resp.(*ua.WriteResponse).Results[0]
}

func (s *typedServer) write(n *Node, v any) ua.StatusCode {
	s.t.Helper()
	return s.writeAt(n, "", v)
}

// dataType adds a DataType of the namespace as a subtype of super, with the
// encodings given.
func (s *typedServer) dataType(name string, super *ua.NodeID, inverse bool, encodings ...*ua.NodeID) *ua.NodeID {
	s.t.Helper()
	n := s.ns.AddNode(NewNode(ua.NewStringNodeID(s.ns.ID(), name), Attributes{
		ua.AttributeIDNodeClass:   DataValueFromValue(uint32(ua.NodeClassDataType)),
		ua.AttributeIDBrowseName:  DataValueFromValue(&ua.QualifiedName{NamespaceIndex: s.ns.ID(), Name: name}),
		ua.AttributeIDDisplayName: DataValueFromValue(&ua.LocalizedText{Text: name}),
	}, nil, nil))
	if inverse {
		n.AddRef(s.srv.Node(super), RefType(id.HasSubtype), false)
	} else {
		s.srv.Node(super).AddRef(n, RefType(id.HasSubtype), true)
	}
	for _, e := range encodings {
		enc := s.ns.AddNode(NewNode(e, Attributes{
			ua.AttributeIDNodeClass:  DataValueFromValue(uint32(ua.NodeClassObject)),
			ua.AttributeIDBrowseName: DataValueFromValue(&ua.QualifiedName{Name: "Default Binary"}),
		}, nil, nil))
		n.AddRef(enc, RefType(id.HasEncoding), true)
	}
	return n.ID()
}

func i0(n uint32) *ua.NodeID { return ua.NewNumericNodeID(0, n) }

func structureOf(typeID *ua.NodeID) *ua.ExtensionObject {
	return &ua.ExtensionObject{EncodingMask: ua.ExtensionObjectBinary, TypeID: ua.NewExpandedNodeID(typeID, "", 0), Value: []byte{1}}
}

// TestWrite_DataType: "A Server shall return a Bad_TypeMismatch error if the
// data type of the written value is not the same type or subtype of the
// Attribute's DataType. Based on the DataType hierarchy, subtypes of the
// Attribute DataType shall be accepted by the Server" (Part 4 §5.11.4.2).
func TestWrite_DataType(t *testing.T) {
	s := newTypedServer(t)
	enum := s.dataType("Enum", i0(id.Enumeration), true)
	simple := s.dataType("Simple", i0(id.String), false)
	abstract := s.dataType("Abstract", i0(id.BaseDataType), false)
	s.dataType("OfAbstract", abstract, false)
	s.dataType("Concrete", abstract, false)
	ok, bad := ua.StatusOK, ua.StatusBadTypeMismatch
	for _, x := range []struct {
		name     string
		dataType *ua.NodeID
		rank     int32
		current  any
		value    any
		want     ua.StatusCode
	}{
		{"the same", i0(id.Int32), -1, int32(1), int32(2), ok},
		{"another built-in type", i0(id.Int32), -1, int32(1), int64(2), bad},
		{"as the current value, but not the DataType", i0(id.Double), -1, int32(1), int32(2), bad},
		{"of the DataType, not as the current value", i0(id.Double), -1, int32(1), 2.0, ok},
		{"a simple type", i0(id.Duration), -1, 1.0, 2.0, ok},
		{"not its representation", i0(id.Duration), -1, 1.0, int32(2), bad},
		{"a simple type of another namespace", simple, -1, "a", "b", ok},
		{"not its representation", simple, -1, "a", ua.NewByteStringNodeID(0, nil), bad},
		{"Number", i0(id.Number), -1, int32(1), 2.5, ok},
		{"Number, array", i0(id.Number), -2, int32(1), []uint16{1}, ok},
		{"not a Number", i0(id.Number), -1, int32(1), "x", bad},
		{"Integer", i0(id.Integer), -1, int32(1), int64(2), ok},
		{"UInteger is no Integer", i0(id.Integer), -1, int32(1), uint32(2), bad},
		{"UInteger", i0(id.UInteger), -1, uint32(1), byte(2), ok},
		{"a structure is no Integer", i0(id.Integer), -1, int32(1), structureOf(i0(9999999)), bad},
		{"BaseDataType", i0(id.BaseDataType), -1, int32(1), "x", ok},
		{"Variants", i0(id.Number), 1, []int32{1}, []*ua.Variant{ua.MustVariant(int32(1)), ua.MustVariant(2.0), nil}, ok},
		{"Variants, not all Numbers", i0(id.Number), 1, []int32{1}, []*ua.Variant{ua.MustVariant(int32(1)), ua.MustVariant("x")}, bad},
		{"Variants for a concrete type", i0(id.Int32), 1, []int32{1}, []*ua.Variant{ua.MustVariant(int32(1))}, bad},
		{"Enumeration", i0(id.Enumeration), -1, int32(0), int32(1), ok},
		{"a standard Enumeration", i0(id.ServerState), -1, int32(0), int32(1), ok},
		{"not an Enumeration", i0(id.ServerState), -1, int32(0), uint32(1), bad},
		{"an Enumeration of another namespace", enum, -1, int32(0), int32(1), ok},
		{"not that Enumeration", enum, -1, int32(0), "x", bad},
		{"an abstract type without a subtype", abstract, -1, int32(0), int32(1), bad},
		{"a DataType the server does not have", ua.NewStringNodeID(9, "none"), -1, int32(0), int32(1), ok},
		{"the same, of another type", ua.NewStringNodeID(9, "none"), -1, int32(0), "x", bad},
		{"null", i0(id.Int32), -1, int32(1), nil, ok},
		{"ByteString", i0(id.ByteString), -1, []byte{1}, []byte{2}, ok},
		{"a subtype of ByteString", i0(id.ImagePNG), -1, []byte{1}, []byte{2}, ok},
		{"an array of Byte is no ByteString", i0(id.ByteString), -1, []byte{1}, ua.ByteArray{2}, bad},
		{"a matrix of Variants", i0(id.Number), -2, int32(1), [][]*ua.Variant{{ua.MustVariant(int32(1))}, {nil}}, ok},
		{"a matrix of Variants, not all Numbers", i0(id.Number), 2, [][]*ua.Variant{{nil}}, [][]*ua.Variant{{ua.MustVariant(int32(1))}, {ua.MustVariant("x")}}, bad},
		{"a matrix of Variants for a concrete type", i0(id.Int32), 2, [][]int32{{1}}, [][]*ua.Variant{{ua.MustVariant(int32(1))}}, bad},
	} {
		n := s.variable("v "+x.name+x.dataType.String(), x.dataType, x.rank, x.current)
		require.Equal(t, x.want, s.write(n, x.value), "%s: %T to %v", x.name, x.value, x.dataType)
		if x.want == ok && x.value != nil {
			require.Equal(t, x.value, n.Value().Value.Value(), x.name)
		} else if x.want != ok {
			require.Equal(t, x.current, n.Value().Value.Value(), x.name)
		}
	}
}

// The structures of a Variable are of its DataType or a subtype.
func TestWrite_StructureDataType(t *testing.T) {
	s := newTypedServer(t)
	baseEnc, subEnc, jsonEnc := ua.NewStringNodeID(s.ns.ID(), "BaseBinary"), ua.NewStringNodeID(s.ns.ID(), "SubBinary"), ua.NewStringNodeID(s.ns.ID(), "SubJSON")
	base := s.dataType("Base", i0(id.Structure), false, baseEnc)
	sub := s.dataType("Sub", base, false, subEnc, jsonEnc)
	other := s.dataType("Other", i0(id.Structure), true, ua.NewStringNodeID(s.ns.ID(), "OtherBinary"))
	// The inverse Reference of an encoding, as a NodeSet has it.
	s.srv.Node(subEnc).AddRef(s.srv.Node(sub), RefType(id.HasEncoding), false)
	// Only the DataType has the Reference of the other one.
	require.True(t, s.srv.Node(jsonEnc).removeRefEnd(ua.NewExpandedNodeID(sub, "", 0), i0(id.HasEncoding), false))
	bare := s.dataType("Bare", i0(id.Structure), false)
	ok, bad := ua.StatusOK, ua.StatusBadTypeMismatch
	rp := ua.NewExtensionObject(&ua.RolePermissionType{RoleID: ua.RoleObserver.NodeID()})
	cur := structureOf(baseEnc)
	for _, x := range []struct {
		name     string
		dataType *ua.NodeID
		value    any
		want     ua.StatusCode
	}{
		{"the same", base, structureOf(baseEnc), ok},
		{"a subtype", base, structureOf(subEnc), ok},
		{"another encoding of a subtype", base, structureOf(jsonEnc), ok},
		{"the NodeId of the DataType", base, structureOf(sub), ok},
		{"a supertype", sub, structureOf(baseEnc), bad},
		{"another structure", base, structureOf(ua.NewStringNodeID(s.ns.ID(), "OtherBinary")), bad},
		{"another DataType", base, structureOf(other), bad},
		{"a standard structure", base, rp, bad},
		{"an unknown structure", base, structureOf(ua.NewStringNodeID(9, "x")), bad},
		{"an unknown structure for one without encodings", bare, structureOf(ua.NewStringNodeID(9, "x")), ok},
		{"a known structure for one without encodings", bare, rp, bad},
		{"Structure", i0(id.Structure), structureOf(ua.NewStringNodeID(9, "x")), ok},
		{"BaseDataType", i0(id.BaseDataType), rp, ok},
		{"standard", i0(id.RolePermissionType), rp, ok},
		{"not standard", i0(id.RolePermissionType), structureOf(baseEnc), bad},
		{"a null structure", base, &ua.ExtensionObject{TypeID: ua.NewExpandedNodeID(i0(0), "", 0)}, ok},
		{"no structure", base, int32(1), bad},
	} {
		n := s.variable(x.name, x.dataType, -1, cur)
		require.Equal(t, x.want, s.write(n, x.value), x.name)
	}
	n := s.variable("array", base, 1, []*ua.ExtensionObject{cur})
	require.Equal(t, ok, s.write(n, []*ua.ExtensionObject{structureOf(baseEnc), structureOf(subEnc), nil}))
	require.Equal(t, bad, s.write(n, []*ua.ExtensionObject{structureOf(baseEnc), rp}))
	n = s.variable("matrix", base, 2, [][]*ua.ExtensionObject{{cur}})
	require.Equal(t, ok, s.write(n, [][]*ua.ExtensionObject{{structureOf(baseEnc), structureOf(subEnc)}, {nil, cur}}))
	require.Equal(t, bad, s.write(n, [][]*ua.ExtensionObject{{structureOf(baseEnc), cur}, {cur, rp}}))
	require.Equal(t, bad, s.writeAt(n, "0,0", [][]*ua.ExtensionObject{{rp}}))
	require.Equal(t, ok, s.writeAt(n, "0,0", [][]*ua.ExtensionObject{{cur}}))
	n = s.variable("cube", base, 0, [][][]*ua.ExtensionObject{{{cur}}})
	require.Equal(t, ok, s.write(n, [][][]*ua.ExtensionObject{{{cur, cur}}, {{cur, nil}}}))
	require.Equal(t, bad, s.write(n, [][][]*ua.ExtensionObject{{{cur, cur}}, {{cur, structureOf(other)}}}))
}

// "A ByteString is structurally the same as a one dimensional array of Byte. A
// Server shall accept a ByteString if an array of Byte is expected" (Part 4
// §5.11.4.2).
func TestWrite_ByteStringForByteArray(t *testing.T) {
	s := newTypedServer(t)
	for rank, want := range map[int32]ua.StatusCode{
		1: ua.StatusOK, 0: ua.StatusOK, -2: ua.StatusOK, -3: ua.StatusOK, -1: ua.StatusBadTypeMismatch, 2: ua.StatusBadTypeMismatch,
	} {
		n := s.variable("bytes"+string(rune('a'+rank)), i0(id.Byte), rank, ua.ByteArray{1, 2, 3})
		require.Equal(t, want, s.write(n, []byte{4, 5, 6}), "ValueRank %d", rank)
		if want == ua.StatusOK {
			require.Equal(t, ua.ByteArray{4, 5, 6}, n.Value().Value.Value())
			require.Equal(t, ua.StatusOK, s.writeAt(n, "1:2", []byte{7, 8}))
			require.Equal(t, ua.ByteArray{4, 7, 8}, n.Value().Value.Value())
		}
	}
	n := s.variable("no rank", i0(id.Byte), 1, ua.ByteArray{1})
	n.setAttr(ua.AttributeIDValueRank, &ua.DataValue{})
	require.Equal(t, ua.StatusBadTypeMismatch, s.write(n, []byte{4}))
	n.setAttr(ua.AttributeIDValueRank, DataValueFromValue("1"))
	require.Equal(t, ua.StatusBadTypeMismatch, s.write(n, []byte{4}))
}

// A value of another shape than the current one is taken as the ValueRank
// says.
func TestWrite_ValueRank(t *testing.T) {
	s := newTypedServer(t)
	scalar, array, matrix := int32(5), []int32{5}, [][]int32{{5}, {6}}
	for rank, want := range map[int32][3]bool{
		-3: {true, true, false}, -2: {true, true, true}, -1: {true, false, false},
		0: {false, true, true}, 1: {false, true, false}, 2: {false, false, true}, -4: {false, false, false},
	} {
		for i, v := range []any{scalar, array, matrix} {
			n := s.variable("rank"+string(rune('a'+rank))+string(rune('a'+i)), i0(id.Number), rank, uint16(1))
			st := ua.StatusBadTypeMismatch
			if want[i] {
				st = ua.StatusOK
			}
			require.Equal(t, st, s.write(n, v), "ValueRank %d: %T", rank, v)
		}
	}
	// With an IndexRange the type of the part counts.
	n := s.variable("part", i0(id.Int32), 1, []int32{1, 2, 3})
	require.Equal(t, ua.StatusOK, s.writeAt(n, "1", []int32{9}))
	require.Equal(t, ua.StatusBadTypeMismatch, s.writeAt(n, "1", []int64{9}))
}

// A ValueWriter gets values of the DataType of its Variable only, an array of
// Byte for a ByteString.
func TestWrite_DataTypeOfValueWriter(t *testing.T) {
	s := newTypedServer(t)
	n := s.variable("writer", i0(id.Byte), 1, ua.ByteArray{1})
	v, ok := s.srv.writableValue(n, ua.MustVariant([]byte{2}), valueOf{})
	require.True(t, ok)
	require.Equal(t, ua.ByteArray{2}, v.Value())
	w := &ua.WriteValue{Value: &ua.DataValue{Value: ua.MustVariant([]byte{2})}}
	require.Same(t, w, writeOf(w, w.Value.Value))
	require.Equal(t, v, writeOf(w, v).Value.Value)
	require.Equal(t, []byte{2}, w.Value.Value.Value(), "the request is not changed")
}

// A Variable without a DataType of its own has that of its value, and a node
// in no server takes a value of the type of its current one.
func TestWrite_NoDataType(t *testing.T) {
	s := newTypedServer(t)
	f := s.ns.AddNode(NewVariableNode(ua.NewStringNodeID(s.ns.ID(), "f"), "f", func() *ua.DataValue { return DataValueFromValue(int32(1)) }))
	require.Equal(t, ua.StatusBadTypeMismatch, s.write(f, "x"))
	require.Equal(t, ua.StatusOK, s.write(f, int32(2)))
	for _, dv := range []*ua.DataValue{nil, {}, DataValueFromValue("x"), DataValueFromValue(i0(0)), {Value: ua.MustVariant((*ua.ExpandedNodeID)(nil))}} {
		f.setAttr(ua.AttributeIDDataType, dv)
		require.Nil(t, f.ownDataType())
	}
	alone := NewVariableNode(ua.NewStringNodeID(1, "alone"), "alone", int32(1))
	require.ErrorIs(t, alone.SetAttribute(ua.AttributeIDValue, DataValueFromValue("x")), ua.StatusBadTypeMismatch)
	require.NoError(t, alone.SetAttribute(ua.AttributeIDValue, DataValueFromValue(int32(2))))
	require.False(t, alone.takesOtherValue(ua.MustVariant("x")))
	require.Nil(t, s.srv.encodingsOf(ua.NewStringNodeID(9, "none")))
}

// A Write of another type to a Variable with the SemanticChange bit sets the
// SemanticsChanged bit of its monitored items (Part 3 §5.6.2), as any other.
func TestWrite_OtherTypeSemanticChange(t *testing.T) {
	s := newTypedServer(t)
	n := s.variable("semantic", i0(id.BaseDataType), -1, int32(1))
	level := byte(ua.AccessLevelTypeCurrentRead | ua.AccessLevelTypeCurrentWrite | ua.AccessLevelTypeSemanticChange)
	require.NoError(t, n.SetAttribute(ua.AttributeIDAccessLevel, DataValueFromValue(level)))
	owner := s.variable("owner", i0(id.Int32), -1, int32(1))
	owner.AddRef(n, id.HasProperty, true)
	item := &MonitoredItem{ID: 5, queueSize: 1, Mode: ua.MonitoringModeReporting,
		Req: &ua.MonitoredItemCreateRequest{ItemToMonitor: &ua.ReadValueID{NodeID: owner.ID(), AttributeID: ua.AttributeIDValue}}}
	s.srv.MonitoredItemService.Mu.Lock()
	s.srv.MonitoredItemService.Nodes[owner.ID().String()] = []*MonitoredItem{item}
	s.srv.MonitoredItemService.Mu.Unlock()
	require.Equal(t, ua.StatusOK, s.write(n, "x"))
	require.Equal(t, "x", n.Value().Value.Value())
	// The change is announced after the Write, off its lock.
	require.Eventually(t, func() bool {
		s.srv.MonitoredItemService.Mu.Lock()
		defer s.srv.MonitoredItemService.Mu.Unlock()
		return item.semanticsPending
	}, 30*time.Second, time.Millisecond)
}

// TestWrite_TrimmedString: "When a TrimmedString is specified as a Method
// input argument or written to a Variable and the incoming TrimmedString
// contains leading or trailing whitespace, the Server shall return a
// Bad_TypeMismatch error or shall trim the TrimmedString internally" (Part 5
// §12.43). The server returns Bad_TypeMismatch, also for a subtype and for
// an element of an array, and keeps the value.
func TestWrite_TrimmedString(t *testing.T) {
	s := newTypedServer(t)
	sub := s.dataType("MyTrimmed", i0(id.TrimmedString), false)
	ok, bad := ua.StatusOK, ua.StatusBadTypeMismatch
	for _, x := range []struct {
		name     string
		dataType *ua.NodeID
		rank     int32
		current  any
		value    any
		want     ua.StatusCode
	}{
		{"trimmed", i0(id.TrimmedString), -1, "a", "b c", ok},
		{"empty", i0(id.TrimmedString), -1, "a", "", ok},
		{"leading space", i0(id.TrimmedString), -1, "a", " b", bad},
		{"trailing newline", i0(id.TrimmedString), -1, "a", "b\n", bad},
		{"no-break space", i0(id.TrimmedString), -1, "a", "b ", bad},
		{"ideographic space", i0(id.TrimmedString), -1, "a", "　b", bad},
		{"a subtype", sub, -1, "a", "b ", bad},
		{"a String may have spaces", i0(id.String), -1, "a", " b ", ok},
		{"an array", i0(id.TrimmedString), 1, []string{"a"}, []string{"b", "c"}, ok},
		{"an element of an array", i0(id.TrimmedString), 1, []string{"a"}, []string{"b", "c\t"}, bad},
		{"an element of a matrix", i0(id.TrimmedString), 2, [][]string{{"a"}}, [][]string{{"b"}, {" c"}}, bad},
	} {
		n := s.variable("trim "+x.name, x.dataType, x.rank, x.current)
		require.Equal(t, x.want, s.write(n, x.value), x.name)
		if x.want == bad {
			require.Equal(t, x.current, n.Value().Value.Value(), x.name)
		}
	}
}
