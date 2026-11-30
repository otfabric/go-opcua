// SPDX-License-Identifier: MIT

package addrspace

import (
	"context"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/server/attrs"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// The optional ConformanceUnits of the server for information models
// (docs/profiles.md): what an application puts in the AddressSpace, with an
// imported NodeSet, the Go API or AddNodes, is served as the standard has it.

const (
	modelURI = "urn:conformance:units"
	diURI    = "http://opcfoundation.org/UA/DI/"

	modelXMLTypes = `xmlns="http://opcfoundation.org/UA/2008/02/Types.xsd"`
)

// modelNodeSet has an AddIn bound to an ObjectType and to an Object (Part 3
// §4.10.3, the example of Figures 12 and 13), types of every class with a
// custom supertype, a dictionary entry (Part 19) and Variables with
// EngineeringUnits (Part 8 §5.6.4) and of OptionSetType (Part 5 §7.17).
const modelNodeSet = `<?xml version="1.0" encoding="utf-8"?>
<UANodeSet xmlns="http://opcfoundation.org/UA/2011/03/UANodeSet.xsd">
  <NamespaceUris><Uri>` + modelURI + `</Uri></NamespaceUris>
  <Models><Model ModelUri="` + modelURI + `" Version="1.2.0" PublicationDate="2026-11-01T00:00:00Z"><RequiredModel ModelUri="http://opcfoundation.org/UA/"/></Model></Models>
  <Aliases>
    <Alias Alias="Int32">i=6</Alias>
    <Alias Alias="Double">i=11</Alias>
    <Alias Alias="String">i=12</Alias>
    <Alias Alias="UInt32">i=7</Alias>
    <Alias Alias="Organizes">i=35</Alias>
    <Alias Alias="HasModellingRule">i=37</Alias>
    <Alias Alias="HasEncoding">i=38</Alias>
    <Alias Alias="HasTypeDefinition">i=40</Alias>
    <Alias Alias="HasSubtype">i=45</Alias>
    <Alias Alias="HasProperty">i=46</Alias>
    <Alias Alias="HasComponent">i=47</Alias>
    <Alias Alias="HasDictionaryEntry">i=17597</Alias>
    <Alias Alias="HasAddIn">i=17604</Alias>
  </Aliases>

  <UAObjectType NodeId="ns=1;i=1000" BrowseName="1:MyFeatureType">
    <DisplayName>MyFeatureType</DisplayName>
    <References>
      <Reference ReferenceType="HasSubtype" IsForward="false">i=58</Reference>
      <Reference ReferenceType="HasProperty">ns=1;i=1001</Reference>
      <Reference ReferenceType="HasProperty">ns=1;i=1002</Reference>
    </References>
  </UAObjectType>
  <UAVariable NodeId="ns=1;i=1001" BrowseName="DefaultInstanceBrowseName" DataType="i=20">
    <DisplayName>DefaultInstanceBrowseName</DisplayName>
    <References><Reference ReferenceType="HasTypeDefinition">i=68</Reference></References>
    <Value><QualifiedName ` + modelXMLTypes + `><NamespaceIndex>1</NamespaceIndex><Name>MyFeature</Name></QualifiedName></Value>
  </UAVariable>
  <UAVariable NodeId="ns=1;i=1002" BrowseName="1:MyPropertyM" DataType="Int32">
    <DisplayName>MyPropertyM</DisplayName>
    <References>
      <Reference ReferenceType="HasTypeDefinition">i=68</Reference>
      <Reference ReferenceType="HasModellingRule">i=78</Reference>
    </References>
    <Value><Int32 ` + modelXMLTypes + `>7</Int32></Value>
  </UAVariable>
  <UAObjectType NodeId="ns=1;i=1010" BrowseName="1:MyDeviceType">
    <DisplayName>MyDeviceType</DisplayName>
    <References>
      <Reference ReferenceType="HasSubtype" IsForward="false">i=58</Reference>
      <Reference ReferenceType="HasAddIn">ns=1;i=1011</Reference>
    </References>
  </UAObjectType>
  <UAObject NodeId="ns=1;i=1011" BrowseName="1:MyFeature">
    <DisplayName>MyFeature</DisplayName>
    <References>
      <Reference ReferenceType="HasTypeDefinition">ns=1;i=1000</Reference>
      <Reference ReferenceType="HasModellingRule">i=78</Reference>
    </References>
  </UAObject>
  <UAObject NodeId="ns=1;i=1020" BrowseName="1:Machine">
    <DisplayName>Machine</DisplayName>
    <References>
      <Reference ReferenceType="Organizes" IsForward="false">i=85</Reference>
      <Reference ReferenceType="HasTypeDefinition">i=58</Reference>
      <Reference ReferenceType="HasAddIn">ns=1;i=1021</Reference>
      <Reference ReferenceType="HasDictionaryEntry">ns=1;i=4000</Reference>
    </References>
  </UAObject>
  <UAObject NodeId="ns=1;i=1021" BrowseName="1:MyFeature">
    <DisplayName>MyFeature</DisplayName>
    <References>
      <Reference ReferenceType="HasTypeDefinition">ns=1;i=1000</Reference>
      <Reference ReferenceType="HasProperty">ns=1;i=1022</Reference>
    </References>
  </UAObject>
  <UAVariable NodeId="ns=1;i=1022" BrowseName="1:MyPropertyM" DataType="Int32">
    <DisplayName>MyPropertyM</DisplayName>
    <References><Reference ReferenceType="HasTypeDefinition">i=68</Reference></References>
    <Value><Int32 ` + modelXMLTypes + `>21</Int32></Value>
  </UAVariable>

  <UAReferenceType NodeId="ns=1;i=2000" BrowseName="1:Feeds" IsAbstract="true">
    <DisplayName>Feeds</DisplayName>
    <References><Reference ReferenceType="HasSubtype" IsForward="false">i=33</Reference></References>
  </UAReferenceType>
  <UAReferenceType NodeId="ns=1;i=2001" BrowseName="1:FeedsWater">
    <DisplayName>FeedsWater</DisplayName>
    <References><Reference ReferenceType="HasSubtype" IsForward="false">ns=1;i=2000</Reference></References>
  </UAReferenceType>
  <UAObjectType NodeId="ns=1;i=2010" BrowseName="1:PumpType">
    <DisplayName>PumpType</DisplayName>
    <References><Reference ReferenceType="HasSubtype" IsForward="false">ns=1;i=1010</Reference></References>
  </UAObjectType>
  <UAVariableType NodeId="ns=1;i=2020" BrowseName="1:FlowType" DataType="Double">
    <DisplayName>FlowType</DisplayName>
    <References><Reference ReferenceType="HasSubtype" IsForward="false">i=17497</Reference></References>
  </UAVariableType>
  <UAVariableType NodeId="ns=1;i=2021" BrowseName="1:WaterFlowType" DataType="Double">
    <DisplayName>WaterFlowType</DisplayName>
    <References><Reference ReferenceType="HasSubtype" IsForward="false">ns=1;i=2020</Reference></References>
  </UAVariableType>
  <UADataType NodeId="ns=1;i=2030" BrowseName="1:Base" IsAbstract="true">
    <DisplayName>Base</DisplayName>
    <References><Reference ReferenceType="HasSubtype" IsForward="false">i=22</Reference></References>
    <Definition Name="1:Base"><Field Name="Name" DataType="String"/></Definition>
  </UADataType>
  <UADataType NodeId="ns=1;i=2031" BrowseName="1:Setting">
    <DisplayName>Setting</DisplayName>
    <References><Reference ReferenceType="HasSubtype" IsForward="false">ns=1;i=2030</Reference></References>
    <Definition Name="1:Setting"><Field Name="Speed" DataType="Int32"/></Definition>
  </UADataType>
  <UAObject NodeId="ns=1;i=2032" BrowseName="Default Binary" SymbolicName="DefaultBinary">
    <DisplayName>Default Binary</DisplayName>
    <References>
      <Reference ReferenceType="HasEncoding" IsForward="false">ns=1;i=2031</Reference>
      <Reference ReferenceType="HasTypeDefinition">i=76</Reference>
    </References>
  </UAObject>
  <UAObject NodeId="ns=1;i=2033" BrowseName="Default XML" SymbolicName="DefaultXml">
    <DisplayName>Default XML</DisplayName>
    <References>
      <Reference ReferenceType="HasEncoding" IsForward="false">ns=1;i=2031</Reference>
      <Reference ReferenceType="HasTypeDefinition">i=76</Reference>
    </References>
  </UAObject>
  <UAObject NodeId="ns=1;i=2034" BrowseName="Default JSON" SymbolicName="DefaultJson">
    <DisplayName>Default JSON</DisplayName>
    <References>
      <Reference ReferenceType="HasEncoding" IsForward="false">ns=1;i=2031</Reference>
      <Reference ReferenceType="HasTypeDefinition">i=76</Reference>
    </References>
  </UAObject>
  <UADataType NodeId="ns=1;i=2040" BrowseName="1:Mode">
    <DisplayName>Mode</DisplayName>
    <References><Reference ReferenceType="HasSubtype" IsForward="false">i=29</Reference></References>
    <Definition Name="1:Mode"><Field Name="Off" Value="0"/><Field Name="On" Value="1"/></Definition>
  </UADataType>
  <UAObjectType NodeId="ns=1;i=2050" BrowseName="1:PumpEventType" IsAbstract="true">
    <DisplayName>PumpEventType</DisplayName>
    <References><Reference ReferenceType="HasSubtype" IsForward="false">i=2130</Reference></References>
  </UAObjectType>
  <UAObjectType NodeId="ns=1;i=2051" BrowseName="1:PumpStoppedEventType">
    <DisplayName>PumpStoppedEventType</DisplayName>
    <References><Reference ReferenceType="HasSubtype" IsForward="false">ns=1;i=2050</Reference></References>
  </UAObjectType>

  <UAVariable NodeId="ns=1;i=3000" BrowseName="1:Pressure" DataType="Double">
    <DisplayName>Pressure</DisplayName>
    <References>
      <Reference ReferenceType="Organizes" IsForward="false">i=85</Reference>
      <Reference ReferenceType="HasTypeDefinition">i=17497</Reference>
      <Reference ReferenceType="HasProperty">ns=1;i=3001</Reference>
    </References>
    <Value><Double ` + modelXMLTypes + `>4.5</Double></Value>
  </UAVariable>
  <UAVariable NodeId="ns=1;i=3001" BrowseName="EngineeringUnits" DataType="i=887">
    <DisplayName>EngineeringUnits</DisplayName>
    <References><Reference ReferenceType="HasTypeDefinition">i=68</Reference></References>
    <Value>
      <ExtensionObject ` + modelXMLTypes + `>
        <TypeId><Identifier>i=888</Identifier></TypeId>
        <Body>
          <EUInformation>
            <NamespaceUri>http://www.opcfoundation.org/UA/units/un/cefact</NamespaceUri>
            <UnitId>4342098</UnitId>
            <DisplayName><Text>bar</Text></DisplayName>
            <Description><Text>bar [unit of pressure]</Text></Description>
          </EUInformation>
        </Body>
      </ExtensionObject>
    </Value>
  </UAVariable>
  <UAVariable NodeId="ns=1;i=3010" BrowseName="1:Flags" DataType="UInt32" AccessLevel="3">
    <DisplayName>Flags</DisplayName>
    <References>
      <Reference ReferenceType="Organizes" IsForward="false">i=85</Reference>
      <Reference ReferenceType="HasTypeDefinition">i=11487</Reference>
      <Reference ReferenceType="HasProperty">ns=1;i=3011</Reference>
      <Reference ReferenceType="HasProperty">ns=1;i=3012</Reference>
    </References>
    <Value><UInt32 ` + modelXMLTypes + `>5</UInt32></Value>
  </UAVariable>
  <UAVariable NodeId="ns=1;i=3011" BrowseName="OptionSetValues" DataType="i=21" ValueRank="1" ArrayDimensions="0">
    <DisplayName>OptionSetValues</DisplayName>
    <References><Reference ReferenceType="HasTypeDefinition">i=68</Reference></References>
    <Value>
      <ListOfLocalizedText ` + modelXMLTypes + `>
        <LocalizedText><Text>Running</Text></LocalizedText>
        <LocalizedText><Text></Text></LocalizedText>
        <LocalizedText><Text>Local</Text></LocalizedText>
      </ListOfLocalizedText>
    </Value>
  </UAVariable>
  <UAVariable NodeId="ns=1;i=3012" BrowseName="BitMask" DataType="i=1" ValueRank="1" ArrayDimensions="0">
    <DisplayName>BitMask</DisplayName>
    <References><Reference ReferenceType="HasTypeDefinition">i=68</Reference></References>
    <Value><ListOfBoolean ` + modelXMLTypes + `><Boolean>true</Boolean><Boolean>false</Boolean><Boolean>true</Boolean></ListOfBoolean></Value>
  </UAVariable>

  <UAObject NodeId="ns=1;i=4000" BrowseName="1:0112/2//a/61360_4#AAE867#001">
    <DisplayName>0112/2//a/61360_4#AAE867#001</DisplayName>
    <References>
      <Reference ReferenceType="HasComponent" IsForward="false">i=17594</Reference>
      <Reference ReferenceType="HasTypeDefinition">i=17598</Reference>
    </References>
  </UAObject>
</UANodeSet>`

// modelRig is a server with the fixture, so that the index of a namespace of
// a NodeSet is not the one in the document, modelNodeSet and Node Management.
type modelRig struct {
	t   *testing.T
	ctx context.Context
	c   *opcua.Client
	f   *testutil.Fixture
	srv *server.Server
	ns  uint16
}

func newModelRig(t *testing.T) *modelRig {
	t.Helper()
	c, f, srv, _ := setupWith(t, func(srv *server.Server, _ *testutil.Fixture) {
		require.NoError(t, srv.ImportNodeSetXML([]byte(modelNodeSet)))
	}, server.EnableNodeManagement())
	r := &modelRig{t: t, ctx: context.Background(), c: c, f: f, srv: srv}
	ns, err := c.FindNamespace(r.ctx, modelURI)
	require.NoError(t, err)
	require.NotEqual(t, uint16(1), ns, "the document has the index 1")
	r.ns = ns
	return r
}

func (r *modelRig) node(n uint32) *ua.NodeID { return ua.NewNumericNodeID(r.ns, n) }

func (r *modelRig) name(s string) *ua.QualifiedName {
	return &ua.QualifiedName{NamespaceIndex: r.ns, Name: s}
}

// refs returns the targets of the References of exactly the type.
func (r *modelRig) refs(n *ua.NodeID, typ uint32, dir ua.BrowseDirection) []*ua.ReferenceDescription {
	r.t.Helper()
	refs, err := r.c.Node(n).References(r.ctx, typ, dir, ua.NodeClassAll, false)
	require.NoError(r.t, err)
	return refs
}

// translate returns the target of a path of hierarchical References.
func (r *modelRig) translate(start *ua.NodeID, names ...*ua.QualifiedName) *ua.NodeID {
	r.t.Helper()
	n, err := r.c.Node(start).TranslateBrowsePathsToNodeIDs(r.ctx, names)
	require.NoError(r.t, err)
	return n
}

// value reads a Value.
func (r *modelRig) value(n *ua.NodeID) any {
	r.t.Helper()
	dv, err := r.c.ReadValue(r.ctx, n)
	require.NoError(r.t, err)
	require.Equal(r.t, ua.StatusOK, dv.Status, n)
	require.NotNil(r.t, dv.Value, n)
	return dv.Value.Value()
}

// attr reads an Attribute.
func (r *modelRig) attr(n *ua.NodeID, a ua.AttributeID) any {
	r.t.Helper()
	dv := readAttrs(r.t, r.c, n, a)[0]
	require.Equal(r.t, ua.StatusOK, dv.Status, n)
	require.NotNil(r.t, dv.Value, n)
	return dv.Value.Value()
}

// add adds a node beneath the Objects folder of the fixture with AddNodes.
func (r *modelRig) add(class ua.NodeClass, typ *ua.NodeID, name string) *ua.NodeID {
	r.t.Helper()
	return r.addTo(r.f.MethodObject, id.HasComponent, class, typ, name)
}

func (r *modelRig) addTo(parent *ua.NodeID, ref uint32, class ua.NodeClass, typ *ua.NodeID, name string) *ua.NodeID {
	r.t.Helper()
	resp, err := r.c.AddNodes(r.ctx, &ua.AddNodesRequest{NodesToAdd: []*ua.AddNodesItem{{
		ParentNodeID: ua.NewExpandedNodeID(parent, "", 0), ReferenceTypeID: refType(ref),
		RequestedNewNodeID: ua.NewExpandedNodeID(ua.NewStringNodeID(r.f.NSIndex, parent.String()+"."+name), "", 0),
		BrowseName:         r.name(name), NodeClass: class, TypeDefinition: ua.NewExpandedNodeID(typ, "", 0),
	}}})
	require.NoError(r.t, err)
	require.Equal(r.t, ua.StatusOK, resp.Results[0].StatusCode)
	return resp.Results[0].AddedNodeID
}

// TestModel_AddInReference: HasAddIn binds an AddIn to an ObjectType and to
// an Object, clients find AddIns "by passing the HasAddIn Reference as filter
// to the Browse Service request" and with the default BrowseName (Part 3
// §4.10.3, §7.20).
func TestModel_AddInReference(t *testing.T) {
	r := newModelRig(t)

	// "It is a subtype of the HasComponent ReferenceType."
	require.Equal(t, ids(refType(id.HasComponent)), targets(r.refs(refType(id.HasAddIn), id.HasSubtype, ua.BrowseDirectionInverse)))
	require.Equal(t, "AddInOf", r.attr(refType(id.HasAddIn), ua.AttributeIDInverseName).(*ua.LocalizedText).Text)
	require.Equal(t, false, r.attr(refType(id.HasAddIn), ua.AttributeIDIsAbstract))

	for _, tc := range []struct {
		name          string
		source, addIn uint32
		property      uint32
		value         int32
	}{
		{"ObjectType", 1010, 1011, 1002, 7},
		{"Object", 1020, 1021, 1022, 21},
	} {
		refs := r.refs(r.node(tc.source), id.HasAddIn, ua.BrowseDirectionForward)
		require.Equal(t, ids(r.node(tc.addIn)), targets(refs), tc.name)
		require.Equal(t, r.name("MyFeature"), refs[0].BrowseName)
		require.Equal(t, ua.NodeClassObject, refs[0].NodeClass)
		require.Equal(t, r.node(1000).String(), refs[0].TypeDefinition.NodeID.String())
		require.Equal(t, ids(r.node(tc.source)), targets(r.refs(r.node(tc.addIn), id.HasAddIn, ua.BrowseDirectionInverse)), tc.name)
		require.Empty(t, r.refs(r.node(tc.source), id.HasComponent, ua.BrowseDirectionForward), "HasAddIn is no HasComponent")
		require.True(t, r.translate(r.node(tc.source), r.name("MyFeature")).Equal(r.node(tc.addIn)), tc.name)
	}
	require.True(t, r.translate(r.node(1020), r.name("MyFeature"), r.name("MyPropertyM")).Equal(r.node(1022)))
	require.Equal(t, int32(21), r.value(r.node(1022)))

	// An instance of the ObjectType has its Mandatory AddIn, by HasAddIn.
	device := r.add(ua.NodeClassObject, r.node(1010), "Device")
	refs := r.refs(device, id.HasAddIn, ua.BrowseDirectionForward)
	require.Len(t, refs, 1)
	require.Equal(t, r.name("MyFeature"), refs[0].BrowseName)
	require.NotEqual(t, r.node(1011).String(), refs[0].NodeID.NodeID.String(), "a copy of the InstanceDeclaration")
	require.Equal(t, int32(7), r.value(r.translate(device, r.name("MyFeature"), r.name("MyPropertyM"))))

	// The application and a client bind AddIns to existing Objects.
	plant := r.srv.Node(r.f.Plant)
	plant.AddRef(r.srv.Node(r.node(1021)), id.HasAddIn, true)
	require.Equal(t, ids(r.node(1021)), targets(r.refs(r.f.Plant, id.HasAddIn, ua.BrowseDirectionForward)))
	added := r.addTo(r.f.Line1, id.HasAddIn, ua.NodeClassObject, r.node(1000), "MyFeature")
	require.Equal(t, ids(added), targets(r.refs(r.f.Line1, id.HasAddIn, ua.BrowseDirectionForward)))
	require.Equal(t, int32(7), r.value(r.translate(r.f.Line1, r.name("MyFeature"), r.name("MyPropertyM"))))
}

// TestModel_DefaultInstanceBrowseName: the ObjectType has the Property, with
// the BrowseName in the namespace of the model, and "It shall only be on the
// type Node" (Part 3 §5.5.2, §4.10.3).
func TestModel_DefaultInstanceBrowseName(t *testing.T) {
	r := newModelRig(t)
	def := r.translate(r.node(1000), &ua.QualifiedName{Name: "DefaultInstanceBrowseName"})
	require.True(t, def.Equal(r.node(1001)))
	require.Equal(t, r.name("MyFeature"), r.value(def), "with the index the model has on the server")
	require.Equal(t, refType(id.QualifiedName).String(), r.attr(def, ua.AttributeIDDataType).(*ua.NodeID).String())
	require.Empty(t, r.refs(def, id.HasModellingRule, ua.BrowseDirectionForward), "no ModellingRule")

	// The instances have the other Properties, and not this one.
	feature := r.add(ua.NodeClassObject, r.node(1000), "MyFeature")
	var names []string
	for _, p := range r.refs(feature, id.HasProperty, ua.BrowseDirectionForward) {
		names = append(names, p.BrowseName.Name)
	}
	require.Equal(t, []string{"MyPropertyM"}, names)

	// An application defines one with the Go API.
	typ := server.NewNode(ua.NewStringNodeID(r.f.NSIndex, "OwnType"), map[ua.AttributeID]*ua.DataValue{
		ua.AttributeIDNodeClass:  server.DataValueFromValue(uint32(ua.NodeClassObjectType)),
		ua.AttributeIDBrowseName: server.DataValueFromValue(attrs.BrowseName("OwnType")),
	}, nil, nil)
	r.f.NS.AddNode(typ)
	r.srv.Node(refType(id.BaseObjectType)).AddRef(typ, id.HasSubtype, true)
	want := &ua.QualifiedName{NamespaceIndex: r.f.NSIndex, Name: "Own"}
	prop := server.NewVariableNode(ua.NewStringNodeID(r.f.NSIndex, "OwnType.Default"), "DefaultInstanceBrowseName", want)
	require.NoError(t, prop.SetAttribute(ua.AttributeIDBrowseName, server.DataValueFromValue(&ua.QualifiedName{Name: "DefaultInstanceBrowseName"})))
	r.f.NS.AddNode(prop)
	typ.AddRef(prop, id.HasProperty, true)
	require.Equal(t, want, r.value(r.translate(typ.ID(), &ua.QualifiedName{Name: "DefaultInstanceBrowseName"})))

	// OPC 10000-100 has them on the types of its AddIns.
	di := r.importDI()
	require.Equal(t, &ua.QualifiedName{NamespaceIndex: di, Name: "Lock"},
		r.value(r.translate(ua.NewNumericNodeID(di, 6388), &ua.QualifiedName{Name: "DefaultInstanceBrowseName"})))
}

// importDI imports OPC 10000-100 and returns the index of its namespace.
func (r *modelRig) importDI() uint16 {
	r.t.Helper()
	doc, err := os.ReadFile("../../uafx/internal/model/Opc.Ua.Di.NodeSet2.xml")
	require.NoError(r.t, err)
	require.NoError(r.t, r.srv.ImportNodeSetXML(doc))
	ns, err := r.c.FindNamespace(r.ctx, diURI)
	require.NoError(r.t, err)
	return ns
}

// TestModel_CustomTypes: "custom types with their full inheritance tree are
// exposed", with "the Encoding Objects" of the Structured DataTypes and the
// EventTypes of the Events (ConformanceUnit Base Info Custom Type System),
// for a model with types of every class, the types of the Go API and OPC
// 10000-100.
func TestModel_CustomTypes(t *testing.T) {
	r := newModelRig(t)
	di := r.importDI()

	supertypes := func(n *ua.NodeID) []string {
		t.Helper()
		var out []string
		for {
			refs := r.refs(n, id.HasSubtype, ua.BrowseDirectionInverse)
			if len(refs) == 0 {
				return out
			}
			require.Len(t, refs, 1, "%s has one supertype", n)
			n = refs[0].NodeID.NodeID
			require.NotContains(t, out, n.String(), "a loop")
			out = append(out, n.String())
		}
	}
	roots := map[ua.NodeClass]*ua.NodeID{
		ua.NodeClassObjectType:    refType(id.BaseObjectType),
		ua.NodeClassVariableType:  refType(id.BaseVariableType),
		ua.NodeClassReferenceType: refType(id.References),
		ua.NodeClassDataType:      refType(id.BaseDataType),
	}

	t.Run("InheritanceTree", func(t *testing.T) {
		for _, tc := range []struct {
			class ua.NodeClass
			node  *ua.NodeID
			want  []*ua.NodeID
		}{
			{ua.NodeClassObjectType, r.node(2010), []*ua.NodeID{r.node(1010), refType(id.BaseObjectType)}},
			{ua.NodeClassVariableType, r.node(2021), []*ua.NodeID{r.node(2020), refType(id.AnalogUnitType),
				refType(id.BaseAnalogType), refType(id.DataItemType), refType(id.BaseDataVariableType), refType(id.BaseVariableType)}},
			{ua.NodeClassReferenceType, r.node(2001), []*ua.NodeID{r.node(2000), refType(id.HierarchicalReferences), refType(id.References)}},
			{ua.NodeClassDataType, r.node(2031), []*ua.NodeID{r.node(2030), refType(id.Structure), refType(id.BaseDataType)}},
			{ua.NodeClassDataType, r.node(2040), []*ua.NodeID{refType(id.Enumeration), refType(id.BaseDataType)}},
			{ua.NodeClassObjectType, r.node(2051), []*ua.NodeID{r.node(2050), refType(id.SystemEventType), refType(id.BaseEventType), refType(id.BaseObjectType)}},
			{ua.NodeClassObjectType, r.f.CustomEventSubType, []*ua.NodeID{r.f.CustomEventType, refType(id.BaseEventType), refType(id.BaseObjectType)}},
		} {
			require.Equal(t, ids(tc.want...), supertypes(tc.node), tc.node)
			require.Equal(t, int32(tc.class), r.attr(tc.node, ua.AttributeIDNodeClass), tc.node)
		}
	})

	// Every type that can be browsed to from the roots, those of the models
	// among them, leads back to its root.
	t.Run("EveryType", func(t *testing.T) {
		structures := map[string]bool{}
		for class, root := range roots {
			seen := map[string]*ua.NodeID{root.String(): root}
			queue := []*ua.NodeID{root}
			for len(queue) > 0 {
				n := queue[0]
				queue = queue[1:]
				for _, ref := range r.refs(n, id.HasSubtype, ua.BrowseDirectionForward) {
					require.Equal(t, class, ref.NodeClass, "%s below %s", ref.NodeID.NodeID, n)
					if sub := ref.NodeID.NodeID; seen[sub.String()] == nil {
						seen[sub.String()] = sub
						queue = append(queue, sub)
					}
				}
			}
			custom := map[uint16]int{}
			for _, n := range seen {
				if n.Namespace() == r.ns || n.Namespace() == di {
					chain := supertypes(n)
					require.NotEmpty(t, chain)
					require.Equal(t, root.String(), chain[len(chain)-1], n)
					custom[n.Namespace()]++
					if slices.Contains(chain, refType(id.Structure).String()) {
						structures[n.String()] = true
					}
				}
			}
			require.NotZero(t, custom[r.ns], class)
			require.NotZero(t, custom[di], class)
		}

		// The Encoding Objects of the Structured DataTypes of the models.
		for s := range structures {
			n, err := ua.ParseNodeID(s)
			require.NoError(t, err)
			if r.attr(n, ua.AttributeIDIsAbstract) == true {
				continue
			}
			var names []string
			for _, e := range r.refs(n, id.HasEncoding, ua.BrowseDirectionForward) {
				names = append(names, e.BrowseName.Name)
				require.Equal(t, refType(id.DataTypeEncodingType).String(), e.TypeDefinition.NodeID.String())
			}
			require.ElementsMatch(t, []string{"Default Binary", "Default XML", "Default JSON"}, names, s)
		}
		require.True(t, structures[r.node(2031).String()])
	})

	t.Run("Events", func(t *testing.T) {
		filter := &ua.EventFilter{SelectClauses: []*ua.SimpleAttributeOperand{{
			TypeDefinitionID: refType(id.BaseEventType), BrowsePath: []*ua.QualifiedName{{Name: "EventType"}}, AttributeID: ua.AttributeIDValue,
		}}, WhereClause: &ua.ContentFilter{}}
		sub, ch, err := r.c.NewSubscription().Interval(fastInterval).MonitorEvents(filter, r.f.EventObject).Start(r.ctx)
		require.NoError(t, err)
		defer func() { _ = sub.Cancel(r.ctx) }()
		require.NoError(t, r.srv.EmitBaseEvent(r.f.EventObject, &server.BaseEvent{EventType: r.node(2051), Time: time.Now().UTC()}))
		typ := nextEvents(t, ch)[0].EventFields[0].Value().(*ua.NodeID)
		require.True(t, typ.Equal(r.node(2051)))
		require.Contains(t, supertypes(typ), refType(id.BaseEventType).String())
		require.Equal(t, r.name("PumpStoppedEventType"), r.attr(typ, ua.AttributeIDBrowseName))
	})
}

// TestModel_EngineeringUnits: Variables with the EngineeringUnits Property, an
// EUInformation, of a NodeSet, of the Go API and of AddNodes (Part 8 §5.6.4).
func TestModel_EngineeringUnits(t *testing.T) {
	r := newModelRig(t)
	units := &ua.QualifiedName{Name: "EngineeringUnits"}
	read := func(n *ua.NodeID) *ua.EUInformation {
		t.Helper()
		prop := r.translate(n, units)
		require.Equal(t, refType(id.EUInformation).String(), r.attr(prop, ua.AttributeIDDataType).(*ua.NodeID).String())
		require.Contains(t, targets(r.refs(n, id.HasProperty, ua.BrowseDirectionForward)), prop.String())
		eu, ok := r.value(prop).(*ua.ExtensionObject).Value.(*ua.EUInformation)
		require.True(t, ok)
		return eu
	}

	// The UN/CEFACT code BAR (Part 8 §5.6.4.2).
	require.Equal(t, &ua.EUInformation{
		NamespaceURI: "http://www.opcfoundation.org/UA/units/un/cefact", UnitID: 4342098,
		DisplayName: ua.NewLocalizedText("bar"), Description: ua.NewLocalizedText("bar [unit of pressure]"),
	}, read(r.node(3000)))

	// "The EUInformation.namespaceUri will indicate the alternate namespace."
	own := &ua.EUInformation{NamespaceURI: "urn:conformance:own-units", UnitID: -1,
		DisplayName: ua.NewLocalizedText("pc/min"), Description: ua.NewLocalizedText("pieces per minute")}
	prop := server.NewVariableNode(ua.NewStringNodeID(r.f.NSIndex, "Analog.EngineeringUnits"), "EngineeringUnits", ua.NewExtensionObject(own))
	require.NoError(t, prop.SetAttribute(ua.AttributeIDBrowseName, server.DataValueFromValue(units)))
	require.NoError(t, prop.SetAttribute(ua.AttributeIDDataType, server.DataValueFromValue(ua.NewNumericExpandedNodeID(0, id.EUInformation))))
	r.f.NS.AddNode(prop)
	r.srv.Node(r.f.Analog).AddRef(prop, id.HasProperty, true)
	require.Equal(t, own, read(r.f.Analog))

	// It is Mandatory on AnalogUnitType (Part 8 §5.3.2.4), so AddNodes adds it.
	added := r.add(ua.NodeClassVariable, r.node(2021), "Flow")
	require.NoError(t, r.srv.Node(r.translate(added, units)).SetAttribute(ua.AttributeIDValue, server.DataValueFromValue(ua.NewExtensionObject(own))))
	require.Equal(t, own, read(added))
}

// TestModel_OptionSet: Variables of OptionSetType, of a NodeSet and of
// AddNodes, with the OptionSetValues, Mandatory, and the BitMask (Part 5
// §7.17 Table 87).
func TestModel_OptionSet(t *testing.T) {
	r := newModelRig(t)
	require.Equal(t, ids(refType(id.BaseDataVariableType)), targets(r.refs(refType(id.OptionSetType), id.HasSubtype, ua.BrowseDirectionInverse)))
	rules := map[string]uint32{}
	for _, p := range r.refs(refType(id.OptionSetType), id.HasProperty, ua.BrowseDirectionForward) {
		rules[p.BrowseName.Name] = r.refs(p.NodeID.NodeID, id.HasModellingRule, ua.BrowseDirectionForward)[0].NodeID.NodeID.IntID()
	}
	require.Equal(t, map[string]uint32{"OptionSetValues": id.ModellingRuleMandatory, "BitMask": id.ModellingRuleOptional}, rules)

	// The bit mask, with a name for each bit but the second.
	flags := r.node(3010)
	typ, err := r.c.Node(flags).TypeDefinition(r.ctx)
	require.NoError(t, err)
	require.Equal(t, refType(id.OptionSetType).String(), typ.String())
	texts := r.value(r.translate(flags, &ua.QualifiedName{Name: "OptionSetValues"})).([]*ua.LocalizedText)
	require.Len(t, texts, 3)
	require.Equal(t, []string{"Running", "", "Local"}, []string{texts[0].Text, texts[1].Text, texts[2].Text})
	bits := r.value(flags).(uint32)
	mask := r.value(r.translate(flags, &ua.QualifiedName{Name: "BitMask"})).([]bool)
	for i, set := range mask {
		require.Equal(t, bits&(1<<i) != 0, set, "bit %d", i)
	}
	st, err := r.c.WriteNodeValue(r.ctx, flags, uint32(4))
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, st)
	require.Equal(t, uint32(4), r.value(flags))

	// An instance a client adds has OptionSetValues, and no BitMask.
	added := r.add(ua.NodeClassVariable, refType(id.OptionSetType), "Options")
	props := r.refs(added, id.HasProperty, ua.BrowseDirectionForward)
	require.Len(t, props, 1)
	require.Equal(t, "OptionSetValues", props[0].BrowseName.Name)
	require.Equal(t, refType(id.LocalizedText).String(), r.attr(props[0].NodeID.NodeID, ua.AttributeIDDataType).(*ua.NodeID).String())
	require.Equal(t, int32(1), r.attr(props[0].NodeID.NodeID, ua.AttributeIDValueRank))
}

// TestModel_Locations: the Locations Object, a folder of the Objects folder,
// is "the browse entry point for Object Nodes which represent different types
// of locations", with Organizes References only (Part 5 §8.2.12).
func TestModel_Locations(t *testing.T) {
	r := newModelRig(t)
	locations := refType(id.Locations)
	require.Contains(t, targets(r.refs(refType(id.ObjectsFolder), id.Organizes, ua.BrowseDirectionForward)), locations.String())
	require.True(t, r.translate(refType(id.ObjectsFolder), &ua.QualifiedName{Name: "Locations"}).Equal(locations))
	typ, err := r.c.Node(locations).TypeDefinition(r.ctx)
	require.NoError(t, err)
	require.Equal(t, refType(id.FolderType).String(), typ.String())

	r.srv.Node(locations).AddRef(r.srv.Node(r.f.Plant), id.Organizes, true)
	refs, err := r.c.Node(locations).References(r.ctx, id.HierarchicalReferences, ua.BrowseDirectionForward, ua.NodeClassAll, true)
	require.NoError(t, err)
	require.Equal(t, ids(r.f.Plant), targets(refs))
	require.Equal(t, uint32(id.Organizes), refs[0].ReferenceTypeID.IntID())
}

// TestModel_NamespaceMetadata: every namespace of the server but a
// MapNamespace, which promises no static NodeId, has a NamespaceMetadata
// Object with the Mandatory Properties (Part 5 §6.3.13 Table 22, §6.3.14), and
// the static NodeIds of a model are those its NodeSet has.
func TestModel_NamespaceMetadata(t *testing.T) {
	r := newModelRig(t)
	r.importDI()
	server.NewMapNamespace(r.srv, "urn:conformance:map")

	type meta struct {
		version string
		subset  bool
		types   []int32
		ranges  []string
		pattern string
	}
	got := map[string]meta{}
	for _, ref := range r.refs(refType(id.ServerNamespaces), id.HasComponent, ua.BrowseDirectionForward) {
		require.Equal(t, refType(id.NamespaceMetadataType).String(), ref.TypeDefinition.NodeID.String())
		props := map[string]any{}
		for _, name := range []string{"NamespaceUri", "NamespaceVersion", "NamespacePublicationDate", "IsNamespaceSubset",
			"StaticNodeIdTypes", "StaticNumericNodeIdRange", "StaticStringNodeIdPattern"} {
			props[name] = r.value(r.translate(ref.NodeID.NodeID, &ua.QualifiedName{Name: name}))
		}
		require.IsType(t, time.Time{}, props["NamespacePublicationDate"])
		uri := props["NamespaceUri"].(string)
		require.NotContains(t, got, uri)
		got[uri] = meta{
			version: props["NamespaceVersion"].(string), subset: props["IsNamespaceSubset"].(bool),
			types: props["StaticNodeIdTypes"].([]int32), ranges: props["StaticNumericNodeIdRange"].([]string),
			pattern: props["StaticStringNodeIdPattern"].(string),
		}
	}
	uris, err := r.c.NamespaceArray(r.ctx)
	require.NoError(t, err)
	for _, uri := range uris {
		if uri == "urn:conformance:map" {
			require.NotContains(t, got, uri)
			continue
		}
		require.Contains(t, got, uri)
	}
	require.Len(t, got, len(uris)-1)

	const static = int32(0) // IdType Numeric (Part 3 §8.18)
	require.Equal(t, []int32{static}, got["http://opcfoundation.org/UA/"].types)
	require.NotEmpty(t, got["http://opcfoundation.org/UA/"].ranges)
	require.Equal(t, []int32{static}, got[diURI].types)
	require.Equal(t, []string{"1:2147483647"}, got[diURI].ranges)
	require.NotEmpty(t, got[diURI].version)
	// A NodeSet without NamespaceMetadata, and a namespace of the program.
	require.Equal(t, meta{version: "1.2.0", subset: true, types: []int32{}, ranges: []string{}}, got[modelURI])
	require.Equal(t, meta{types: []int32{}, ranges: []string{}}, got["http://otfabric.com/conformance"])
}

// TestModel_Interfaces: the InterfaceTypes folder organizes BaseInterfaceType,
// from which every Interface is browsable, HasInterface is a
// NonHierarchicalReferences and the filter a client finds Interfaces with, and
// there is no instance of an Interface, an abstract type (Part 3 §4.10.2, §7.19;
// Part 5 §8.2.11). The rules of §4.10.2 for what applies an Interface are those
// of the model: the server does not check them.
func TestModel_Interfaces(t *testing.T) {
	r := newModelRig(t)
	di := r.importDI()
	base, vendorNameplate := refType(id.BaseInterfaceType), ua.NewNumericNodeID(di, 15035)
	require.Contains(t, targets(r.refs(refType(id.TypesFolder), id.Organizes, ua.BrowseDirectionForward)), refType(id.InterfaceTypes).String())
	require.Equal(t, ids(base), targets(r.refs(refType(id.InterfaceTypes), id.Organizes, ua.BrowseDirectionForward)))
	require.Equal(t, ids(refType(id.BaseObjectType)), targets(r.refs(base, id.HasSubtype, ua.BrowseDirectionInverse)))
	require.Equal(t, true, r.attr(base, ua.AttributeIDIsAbstract))
	require.Equal(t, ids(refType(id.NonHierarchicalReferences)), targets(r.refs(refType(id.HasInterface), id.HasSubtype, ua.BrowseDirectionInverse)))
	require.Contains(t, targets(r.refs(base, id.HasSubtype, ua.BrowseDirectionForward)), vendorNameplate.String())

	// ComponentType of OPC 10000-100 has the Interface.
	require.Equal(t, &ua.QualifiedName{NamespaceIndex: di, Name: "IVendorNameplateType"}, r.attr(vendorNameplate, ua.AttributeIDBrowseName))
	users := r.refs(vendorNameplate, id.HasInterface, ua.BrowseDirectionInverse)
	require.NotEmpty(t, users)
	for _, u := range users {
		require.Contains(t, targets(r.refs(u.NodeID.NodeID, id.HasInterface, ua.BrowseDirectionForward)), vendorNameplate.String())
	}

	resp, err := r.c.AddNodes(r.ctx, &ua.AddNodesRequest{NodesToAdd: []*ua.AddNodesItem{{
		ParentNodeID: ua.NewExpandedNodeID(r.f.MethodObject, "", 0), ReferenceTypeID: refType(id.HasComponent),
		RequestedNewNodeID: ua.NewExpandedNodeID(ua.NewStringNodeID(r.f.NSIndex, "AnInterface"), "", 0),
		BrowseName:         r.name("AnInterface"), NodeClass: ua.NodeClassObject, TypeDefinition: ua.NewExpandedNodeID(vendorNameplate, "", 0),
	}}})
	require.NoError(t, err)
	require.Equal(t, ua.StatusBadTypeDefinitionInvalid, resp.Results[0].StatusCode)
}

// TestModel_DictionaryEntries: a client follows HasDictionaryEntry from a Node
// to its dictionary entry, below the Dictionaries folder, and back to the Nodes
// that have the entry (OPC 10000-19 §5.3, §6.1).
func TestModel_DictionaryEntries(t *testing.T) {
	r := newModelRig(t)
	r.srv.Node(r.node(3000)).AddRef(r.srv.Node(r.node(4000)), id.HasDictionaryEntry, true)

	for _, n := range []*ua.NodeID{r.node(1020), r.node(3000)} {
		entries, err := r.c.Node(n).ReferencedNodes(r.ctx, id.HasDictionaryEntry, ua.BrowseDirectionForward, ua.NodeClassObject, true)
		require.NoError(t, err)
		require.Len(t, entries, 1)
		require.True(t, entries[0].ID.Equal(r.node(4000)))
		typ, err := entries[0].TypeDefinition(r.ctx)
		require.NoError(t, err)
		require.Equal(t, refType(id.IrdiDictionaryEntryType).String(), typ.String())
		name, err := entries[0].BrowseName(r.ctx)
		require.NoError(t, err)
		require.Equal(t, r.name("0112/2//a/61360_4#AAE867#001"), name)
	}
	require.Equal(t, ids(refType(id.DictionaryEntryType), refType(id.BaseObjectType)),
		ids(r.refs(refType(id.IrdiDictionaryEntryType), id.HasSubtype, ua.BrowseDirectionInverse)[0].NodeID.NodeID,
			r.refs(refType(id.DictionaryEntryType), id.HasSubtype, ua.BrowseDirectionInverse)[0].NodeID.NodeID))
	require.Contains(t, targets(r.refs(refType(id.Dictionaries), id.HasComponent, ua.BrowseDirectionForward)), r.node(4000).String())

	// "DictionaryEntryOf": the Nodes related by the entry.
	related, err := r.c.Node(r.node(4000)).ReferencedNodes(r.ctx, id.HasDictionaryEntry, ua.BrowseDirectionInverse, ua.NodeClassAll, true)
	require.NoError(t, err)
	require.Len(t, related, 2)
	require.ElementsMatch(t, ids(r.node(1020), r.node(3000)), ids(related[0].ID, related[1].ID))

	// A Node without an entry.
	none, err := r.c.Node(r.f.Plant).ReferencedNodes(r.ctx, id.HasDictionaryEntry, ua.BrowseDirectionForward, ua.NodeClassAll, true)
	require.NoError(t, err)
	require.Empty(t, none)
}
