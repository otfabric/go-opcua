// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// configurationVersion returns the ConfigurationVersion of the namespace uri,
// false when its NamespaceMetadata Object has none.
func configurationVersion(t *testing.T, s *Server, uri string) (uint32, bool) {
	t.Helper()
	obj := s.namespaceMetadataNode(uri)
	require.NotNil(t, obj)
	prop := obj.property("ConfigurationVersion")
	if prop == nil {
		return 0, false
	}
	v, ok := prop.Value().Value.Value().(uint32)
	require.True(t, ok)
	return v, true
}

func constantBits(bits ua.AccessLevelExType) *ua.DataValue {
	return DataValueFromValue(uint32(bits))
}

// TestConfigurationVersion: a namespace with a Variable whose AccessLevelEx
// has the Constant bit has a ConfigurationVersion, which each change of the
// Value of such a Variable changes, and that of no other (Part 3 §8.58, Part
// 5 §6.3.13).
func TestConfigurationVersion(t *testing.T) {
	srv := newTestServer()
	ns, obj := addTestNamespace(srv)
	con := NewVariableNode(ua.NewStringNodeID(ns.ID(), "constant"), "constant", int32(1))
	require.NoError(t, con.SetAttribute(ua.AttributeIDAccessLevelEx, constantBits(ua.AccessLevelExTypeConstant)))
	ns.AddNode(con)
	obj.AddRef(con, id.HasComponent, true)
	plain := ns.AddNewVariableStringNode("plain", int32(1))
	obj.AddRef(plain, id.HasComponent, true)

	before := versionTime(time.Now())
	require.NoError(t, con.SetAttribute(ua.AttributeIDValue, DataValueFromValue(int32(2)))) // no metadata yet
	srv.startNamespaceMetadata()
	v0, ok := configurationVersion(t, srv, ns.Name())
	require.True(t, ok)
	require.GreaterOrEqual(t, v0, before, "the VersionTime of the Start")
	_, ok = configurationVersion(t, srv, "http://opcfoundation.org/UA/")
	require.False(t, ok, "no Constant Variable in namespace 0")

	prop := srv.namespaceMetadataNode(ns.Name()).property("ConfigurationVersion")
	dt, err := prop.Attribute(ua.AttributeIDDataType)
	require.NoError(t, err)
	require.Equal(t, uint32(id.VersionTime), dt.Value.Value.Value().(*ua.ExpandedNodeID).NodeID.IntID())

	// Each change is another version, also within a second.
	last := v0
	changed := func(want bool, msg string) {
		t.Helper()
		v, _ := configurationVersion(t, srv, ns.Name())
		if want {
			require.Greater(t, v, last, msg)
		} else {
			require.Equal(t, last, v, msg)
		}
		last = v
	}
	// changedLater: the announcer of the server may change the version on
	// its own goroutine after ChangeNotification returned.
	changedLater := func(msg string) {
		t.Helper()
		var v uint32
		require.Eventually(t, func() bool {
			v, _ = configurationVersion(t, srv, ns.Name())
			return v > last
		}, 10*time.Second, time.Millisecond, msg)
		last = v
	}
	require.NoError(t, con.SetAttribute(ua.AttributeIDValue, DataValueFromValue(int32(3))))
	changed(true, "set")
	require.NoError(t, con.SetAttribute(ua.AttributeIDValue, DataValueFromValue(int32(3))))
	changed(false, "the same Value")
	require.NoError(t, plain.SetAttribute(ua.AttributeIDValue, DataValueFromValue(int32(3))))
	changed(false, "not Constant")
	require.Equal(t, ua.StatusOK, ns.SetAttribute(con.ID(), ua.AttributeIDValue, DataValueFromValue(int32(4))))
	changed(true, "a Write")
	v := last
	require.Equal(t, ua.StatusOK, ns.SetAttribute(con.ID(), ua.AttributeIDValue, DataValueFromValue(int32(5))))
	changed(true, "one Write")
	require.LessOrEqual(t, last, max(v+1, versionTime(time.Now())), "is one change")

	// A data source announces its changes.
	cur := int32(5)
	con.SetValueFunc(func() *ua.DataValue { return DataValueFromValue(cur) })
	srv.ChangeNotification(con.ID())
	changed(false, "announced without a change")
	cur = 6
	srv.ChangeNotification(con.ID())
	changedLater("announced")
	con.SetValueFunc(func() *ua.DataValue { return nil })
	srv.ChangeNotification(con.ID())
	changed(false, "no Value")

	// SetNamespaceDefaults publishes the metadata again.
	require.NoError(t, srv.SetNamespaceDefaults(ns.Name(), NamespaceDefaults{HasAccessRestrictions: true}))
	changed(false, "not a change of a Value")

	// Both bits: the semantic change and the version.
	sem := ns.AddNewVariableStringNode("semantic", int32(1))
	require.NoError(t, sem.SetAttribute(ua.AttributeIDAccessLevel, DataValueFromValue(byte(ua.AccessLevelTypeCurrentRead|ua.AccessLevelTypeSemanticChange))))
	obj.AddRef(sem, id.HasProperty, true)
	require.NoError(t, sem.SetAttribute(ua.AttributeIDValue, DataValueFromValue(int32(2))))
	changed(false, "SemanticChange only")
	require.NoError(t, sem.SetAttribute(ua.AttributeIDAccessLevelEx, constantBits(ua.AccessLevelExTypeConstant)))
	require.NoError(t, sem.SetAttribute(ua.AttributeIDValue, DataValueFromValue(int32(3))))
	changed(true, "SemanticChange and Constant")
	var val atomic.Int32
	val.Store(3)
	sem.SetValueFunc(func() *ua.DataValue { return DataValueFromValue(val.Load()) })
	// The announcer of the server reads the value after the change.
	val.Store(4)
	srv.ChangeNotification(sem.ID())
	changedLater("SemanticChange and Constant of a data source")
}

// TestConfigurationVersionAfterStart: the first Constant Variable of a
// namespace that is added or marked after Start brings the Property.
func TestConfigurationVersionAfterStart(t *testing.T) {
	srv := newTestServer()
	srv.startNamespaceMetadata()
	for name, mark := range map[string]func(ns *NodeNameSpace, n *Node){
		"added": func(ns *NodeNameSpace, n *Node) {
			require.NoError(t, n.SetAttribute(ua.AttributeIDAccessLevelEx, constantBits(ua.AccessLevelExTypeConstant)))
			ns.AddNode(n)
		},
		"marked": func(ns *NodeNameSpace, n *Node) {
			ns.AddNode(n)
			require.NoError(t, n.SetAttribute(ua.AttributeIDAccessLevelEx, constantBits(ua.AccessLevelExTypeConstant)))
		},
	} {
		ns := NewNodeNameSpace(srv, "urn:test:"+name)
		_, ok := configurationVersion(t, srv, ns.Name())
		require.False(t, ok, name)
		n := NewVariableNode(ua.NewStringNodeID(ns.ID(), "v"), "v", int32(1))
		mark(ns, n)
		v0, ok := configurationVersion(t, srv, ns.Name())
		require.True(t, ok, name)
		require.NoError(t, n.SetAttribute(ua.AttributeIDValue, DataValueFromValue(int32(2))))
		v1, _ := configurationVersion(t, srv, ns.Name())
		require.Greater(t, v1, v0, name)
	}

	// The Constant bit is one of a Variable.
	ns := NewNodeNameSpace(srv, "urn:test:object")
	o := NewFolderNode(ua.NewStringNodeID(ns.ID(), "o"), "o")
	require.NoError(t, o.SetAttribute(ua.AttributeIDAccessLevelEx, constantBits(ua.AccessLevelExTypeConstant)))
	ns.AddNode(o)
	_, ok := configurationVersion(t, srv, ns.Name())
	require.False(t, ok)
}

const versionedNodeSet = `<?xml version="1.0" encoding="utf-8"?>
<UANodeSet xmlns="http://opcfoundation.org/UA/2011/03/UANodeSet.xsd">
  <NamespaceUris><Uri>urn:test:versioned</Uri></NamespaceUris>
  <Models><Model ModelUri="urn:test:versioned" Version="1.0.0" PublicationDate="2026-01-01T00:00:00Z"/></Models>
  <Aliases>
    <Alias Alias="HasTypeDefinition">i=40</Alias>
    <Alias Alias="HasComponent">i=47</Alias>
    <Alias Alias="HasProperty">i=46</Alias>
  </Aliases>
  <UAObject NodeId="ns=1;i=1" BrowseName="1:urn:test:versioned">
    <DisplayName>urn:test:versioned</DisplayName>
    <References>
      <Reference ReferenceType="HasTypeDefinition">i=11616</Reference>
      <Reference ReferenceType="HasComponent" IsForward="false">i=11715</Reference>
    </References>
  </UAObject>
  <UAVariable NodeId="ns=1;i=2" BrowseName="ConfigurationVersion" DataType="i=20998">
    <DisplayName>ConfigurationVersion</DisplayName>
    <References>
      <Reference ReferenceType="HasTypeDefinition">i=68</Reference>
      <Reference ReferenceType="HasProperty" IsForward="false">ns=1;i=1</Reference>
    </References>
    <Value><UInt32 xmlns="http://opcfoundation.org/UA/2008/02/Types.xsd">4000000000</UInt32></Value>
  </UAVariable>
  <UAVariable NodeId="ns=1;i=3" BrowseName="1:Constant" DataType="i=6" AccessLevel="8193">
    <DisplayName>Constant</DisplayName>
    <Value><Int32 xmlns="http://opcfoundation.org/UA/2008/02/Types.xsd">1</Int32></Value>
  </UAVariable>
</UANodeSet>`

// TestConfigurationVersionOfNodeSet: the ConfigurationVersion a NodeSet
// brings is the one that is changed, to a greater value.
func TestConfigurationVersionOfNodeSet(t *testing.T) {
	srv := newTestServer()
	require.NoError(t, srv.ImportNodeSetXML([]byte(versionedNodeSet)))
	v, ok := configurationVersion(t, srv, "urn:test:versioned")
	require.True(t, ok)
	require.Equal(t, uint32(4000000000), v, "before Start")
	srv.startNamespaceMetadata()
	v, _ = configurationVersion(t, srv, "urn:test:versioned")
	require.Equal(t, uint32(4000000001), v, "changed with each restart (Part 3 §8.58 Table 41)")
	require.NoError(t, srv.Node(ua.NewNumericNodeID(1, 3)).SetAttribute(ua.AttributeIDValue, DataValueFromValue(int32(2))))
	v, _ = configurationVersion(t, srv, "urn:test:versioned")
	require.Equal(t, uint32(4000000002), v)
}

// TestConfigurationVersionWithoutMetadata: a node in no NodeNameSpace, and a
// NamespaceMetadata Object the server cannot add to.
func TestConfigurationVersionWithoutMetadata(t *testing.T) {
	srv := newTestServer()
	n := NewVariableNode(ua.NewStringNodeID(1, "v"), "v", int32(1))
	require.NoError(t, n.SetAttribute(ua.AttributeIDAccessLevelEx, constantBits(ua.AccessLevelExTypeConstant)))
	srv.constantAdded(n)
	srv.constantChanged(n)

	srv.startNamespaceMetadata()
	srv.startConfigurationVersion(1, NewFolderNode(ua.NewStringNodeID(1, "o"), "o"))
	taken := NewNodeNameSpace(newTestServer(), "urn:test:no metadata")
	n.ns = taken
	srv.constantChanged(n)
	require.False(t, srv.nsMeta.versioned[1])
	srv.sourceChange(nil)
	srv.sourceChange(ua.NewStringNodeID(9, "none"))
}

// TestWrite_NoSubDataTypes: a Variable whose AccessLevelEx has the
// NoSubDataTypes bit refuses a value of a subtype of its DataType with
// Bad_TypeMismatch (Part 3 §8.58); the wire representation of a simple type
// is taken as the type (Part 4 §5.11.4.2).
func TestWrite_NoSubDataTypes(t *testing.T) {
	srv := newTestServer()
	ns, obj := addTestNamespace(srv)
	svc := &AttributeService{srv: srv}
	write := func(n *Node, v any) ua.StatusCode {
		t.Helper()
		dv := &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(v)}
		resp, err := svc.Write(context.Background(), nil, &ua.WriteRequest{
			RequestHeader: &ua.RequestHeader{},
			NodesToWrite:  []*ua.WriteValue{{NodeID: n.ID(), AttributeID: ua.AttributeIDValue, Value: dv}},
		}, 1)
		require.NoError(t, err)
		return resp.(*ua.WriteResponse).Results[0]
	}
	variable := func(name string, dataType uint32, v any, bits ua.AccessLevelExType) *Node {
		t.Helper()
		n := ns.AddNewVariableStringNode(name, v)
		obj.AddRef(n, id.HasComponent, true)
		require.NoError(t, n.SetAttribute(ua.AttributeIDDataType, DataValueFromValue(ua.NewNumericNodeID(0, dataType))))
		require.NoError(t, n.SetAttribute(ua.AttributeIDAccessLevelEx, constantBits(bits)))
		return n
	}
	const no = ua.AccessLevelExTypeNoSubDataTypes
	require.Equal(t, ua.StatusBadTypeMismatch, write(variable("number", id.Number, int32(1), no), int32(2)))
	require.Equal(t, ua.StatusOK, write(variable("number subtypes", id.Number, int32(1), 0), int32(2)))
	require.Equal(t, ua.StatusOK, write(variable("int", id.Int32, int32(1), no), int32(2)))
	require.Equal(t, ua.StatusOK, write(variable("duration", id.Duration, float64(1), no), float64(2)))

	// Structures: the DataType of the encoding.
	rp := ua.NewExtensionObject(&ua.RolePermissionType{RoleID: ua.RoleObserver.NodeID()})
	rps := []*ua.ExtensionObject{rp}
	require.Equal(t, ua.StatusBadTypeMismatch, write(variable("structure", id.Structure, rp, no), rp))
	require.Equal(t, ua.StatusBadTypeMismatch, write(variable("structures", id.Structure, rps, no), rps))
	matrix := [][]*ua.ExtensionObject{rps}
	require.Equal(t, ua.StatusBadTypeMismatch, write(variable("matrix", id.Structure, matrix, no), matrix))
	require.Equal(t, ua.StatusOK, write(variable("role matrix", id.RolePermissionType, matrix, no), matrix))
	require.Equal(t, ua.StatusOK, write(variable("role", id.RolePermissionType, rp, no), rp))
	require.Equal(t, ua.StatusOK, write(variable("roles", id.RolePermissionType, rps, no), rps))
	unknown := &ua.ExtensionObject{TypeID: ua.NewExpandedNodeID(ua.NewStringNodeID(9, "x"), "", 0)}
	require.Equal(t, ua.StatusOK, write(variable("unknown", id.Structure, rp, no), unknown))

	// Nothing to compare: no value, and a Variable without a DataType.
	n := variable("null", id.Number, int32(1), no)
	require.False(t, srv.refusesSubtype(n, nil, valueOf{}))
	require.False(t, srv.refusesSubtype(n, ua.MustVariant(nil), valueOf{}))
	waitAnnounced(t, srv) // which reads the attributes changed below
	n.attr[ua.AttributeIDDataType] = &ua.DataValue{}
	require.False(t, srv.refusesSubtype(n, ua.MustVariant(int32(1)), valueOf{}))
	// The DataType of a data source is that of its value.
	f := NewVariableNode(ua.NewStringNodeID(ns.ID(), "f"), "f", func() *ua.DataValue { return DataValueFromValue(int32(1)) })
	require.NoError(t, f.SetAttribute(ua.AttributeIDAccessLevelEx, constantBits(no)))
	require.False(t, srv.refusesSubtype(f, ua.MustVariant(int32(1)), valueOf{}))
}

// TestSetNamespaceDefaults_MapNamespace: defaults that would not protect
// anything are refused.
func TestSetNamespaceDefaults_MapNamespace(t *testing.T) {
	srv := newTestServer()
	ns := NewMapNamespace(srv, "urn:test:map")
	require.ErrorContains(t, srv.SetNamespaceDefaults(ns.Name(), NamespaceDefaults{HasAccessRestrictions: true}), "MapNamespace")
	_, ok := srv.NamespaceDefaults(ns.Name())
	require.False(t, ok)
	require.NoError(t, srv.SetNamespaceDefaults(ns.Name(), NamespaceDefaults{}))
}
