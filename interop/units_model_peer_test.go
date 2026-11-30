//go:build interop

// SPDX-License-Identifier: MIT

// ConformanceUnits of the go-opcua server that are content of the address
// space (docs/profiles.md), browsed and read by the peer clients: peer client
// → go-opcua server.
// COVERAGE.md: info.views-folder, info.locations, info.namespace-metadata,
// info.custom-types, info.engineering-units, info.estimated-return-time,
// diagnostics.sampling-intervals
//
// TestGoServer_<peer>Client_Units runs them (units_peer_test.go and the
// *_peer_test.go files).

package interop

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

const (
	unitsModelURI = "urn:otfabric:go-opcua:interop:units-model"
	unitsDIURI    = "http://opcfoundation.org/UA/DI/"
	unitsDIFile   = "../uafx/internal/model/Opc.Ua.Di.NodeSet2.xml"
)

// unitsModel has a type of each class, and an EventType, with a custom
// supertype, and a Variable with the EngineeringUnits bar.
const unitsModel = `<?xml version="1.0" encoding="utf-8"?>
<UANodeSet xmlns="http://opcfoundation.org/UA/2011/03/UANodeSet.xsd">
  <NamespaceUris><Uri>` + unitsModelURI + `</Uri></NamespaceUris>
  <Models><Model ModelUri="` + unitsModelURI + `" Version="1.2.0" PublicationDate="2026-11-01T00:00:00Z"><RequiredModel ModelUri="http://opcfoundation.org/UA/"/></Model></Models>
  <Aliases>
    <Alias Alias="Double">i=11</Alias>
    <Alias Alias="String">i=12</Alias>
    <Alias Alias="Organizes">i=35</Alias>
    <Alias Alias="HasTypeDefinition">i=40</Alias>
    <Alias Alias="HasSubtype">i=45</Alias>
    <Alias Alias="HasProperty">i=46</Alias>
  </Aliases>
  <UAObjectType NodeId="ns=1;i=1010" BrowseName="1:DeviceType">
    <DisplayName>DeviceType</DisplayName>
    <References><Reference ReferenceType="HasSubtype" IsForward="false">i=58</Reference></References>
  </UAObjectType>
  <UAObjectType NodeId="ns=1;i=1011" BrowseName="1:PumpType">
    <DisplayName>PumpType</DisplayName>
    <References><Reference ReferenceType="HasSubtype" IsForward="false">ns=1;i=1010</Reference></References>
  </UAObjectType>
  <UAReferenceType NodeId="ns=1;i=2000" BrowseName="1:Feeds" IsAbstract="true">
    <DisplayName>Feeds</DisplayName>
    <References><Reference ReferenceType="HasSubtype" IsForward="false">i=33</Reference></References>
  </UAReferenceType>
  <UAReferenceType NodeId="ns=1;i=2001" BrowseName="1:FeedsWater">
    <DisplayName>FeedsWater</DisplayName>
    <References><Reference ReferenceType="HasSubtype" IsForward="false">ns=1;i=2000</Reference></References>
  </UAReferenceType>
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
  <UADataType NodeId="ns=1;i=2031" BrowseName="1:Setting" IsAbstract="true">
    <DisplayName>Setting</DisplayName>
    <References><Reference ReferenceType="HasSubtype" IsForward="false">ns=1;i=2030</Reference></References>
    <Definition Name="1:Setting"><Field Name="Unit" DataType="String"/></Definition>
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
    <Value><Double xmlns="http://opcfoundation.org/UA/2008/02/Types.xsd">4.5</Double></Value>
  </UAVariable>
  <UAVariable NodeId="ns=1;i=3001" BrowseName="EngineeringUnits" DataType="i=887">
    <DisplayName>EngineeringUnits</DisplayName>
    <References><Reference ReferenceType="HasTypeDefinition">i=68</Reference></References>
    <Value>
      <ExtensionObject xmlns="http://opcfoundation.org/UA/2008/02/Types.xsd">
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
</UANodeSet>`

// importUnitsModel imports unitsModel and returns its namespace index.
func importUnitsModel(t *testing.T, srv *server.Server) uint16 {
	t.Helper()
	if err := srv.ImportNodeSetXML([]byte(unitsModel)); err != nil {
		t.Fatalf("import the model: %v", err)
	}
	for i, ns := range srv.Namespaces() {
		if ns.Name() == unitsModelURI {
			return uint16(i)
		}
	}
	t.Fatalf("no namespace %s", unitsModelURI)
	return 0
}

// unitRef is a Reference of the browse results of an adapter.
type unitRef struct {
	ReferenceTypeID string `json:"referenceTypeId"`
	IsForward       bool   `json:"isForward"`
	NodeID          string `json:"nodeId"`
	BrowseName      struct {
		NS   uint16 `json:"ns"`
		Name string `json:"name"`
	} `json:"browseName"`
	NodeClass string `json:"nodeClass"`
}

// is reports whether the Reference is a forward one of the type to node.
func (r unitRef) is(refType uint32, node *ua.NodeID) bool {
	typ, err := ua.ParseNodeID(r.ReferenceTypeID)
	target, err2 := ua.ParseNodeID(r.NodeID)
	return err == nil && err2 == nil && r.IsForward && typ.Equal(ua.NewNumericNodeID(0, refType)) && target.Equal(node)
}

// browse returns the forward hierarchical References of a node.
func (p unitPeer) browse(t *testing.T, endpoint string, node *ua.NodeID) []unitRef {
	t.Helper()
	result := p.run(t, endpoint, "browse", "--node", node.String())
	if !result.Success {
		t.Fatalf("browse %s: serviceResult=%s error=%s", node, result.ServiceResult, result.Error)
	}
	var refs []unitRef
	if len(result.Results) > 0 {
		if err := json.Unmarshal(result.Results, &refs); err != nil {
			t.Fatalf("browse %s: %v: %s", node, err, result.Results)
		}
	}
	return refs
}

// assertRef: the References have one of the type to node, which has the
// BrowseName and NodeClass.
func assertRef(t *testing.T, refs []unitRef, refType uint32, node *ua.NodeID, name *ua.QualifiedName, class string) {
	t.Helper()
	i := slices.IndexFunc(refs, func(r unitRef) bool { return r.is(refType, node) })
	if i < 0 {
		t.Errorf("no Reference i=%d to %s (%s) in %+v", refType, node, name.Name, refs)
		return
	}
	if r := refs[i]; r.BrowseName.NS != name.NamespaceIndex || r.BrowseName.Name != name.Name || r.NodeClass != class {
		t.Errorf("%s is the %s %d:%s, want the %s %d:%s", node, r.NodeClass, r.BrowseName.NS, r.BrowseName.Name, class, name.NamespaceIndex, name.Name)
	}
}

// read returns the Values of nodes, which are to be Good.
func (p unitPeer) read(t *testing.T, endpoint string, nodes ...*ua.NodeID) []json.RawMessage {
	t.Helper()
	var args []string
	for _, n := range nodes {
		args = append(args, "--node", n.String())
	}
	result := p.run(t, endpoint, "read", args...)
	var items []diagnosticsReadResult
	if err := json.Unmarshal(result.Results, &items); err != nil || !result.Success || len(items) != len(nodes) {
		t.Fatalf("read %v: %v serviceResult=%s error=%s: %s", nodes, err, result.ServiceResult, result.Error, result.Results)
	}
	var values []json.RawMessage
	for i, it := range items {
		if !statusCodeIs(it.StatusCode, ua.StatusOK) {
			t.Fatalf("read %s: %s", nodes[i], it.StatusCode)
		}
		values = append(values, it.Value)
	}
	return values
}

// structureOf is what a Structure is to be in the results of an adapter
// (opcua-interop CONTAINER_CONTRACT §7.1): its DataType and, by the names of
// the specification, its fields.
type structureOf[T any] struct {
	dataType uint32
	fields   func(*T) map[string]any
}

// euInformation: Part 8 §5.6.4.3.
var euInformation = structureOf[ua.EUInformation]{id.EUInformation, func(s *ua.EUInformation) map[string]any {
	return map[string]any{
		"NamespaceUri": s.NamespaceURI,
		"UnitId":       s.UnitID,
		"DisplayName":  structureText(s.DisplayName),
		"Description":  structureText(s.Description),
	}
}}

// samplingIntervalDiagnostics: Part 5 §12.8.
var samplingIntervalDiagnostics = structureOf[ua.SamplingIntervalDiagnosticsDataType]{id.SamplingIntervalDiagnosticsDataType,
	func(s *ua.SamplingIntervalDiagnosticsDataType) map[string]any {
		return map[string]any{
			"SamplingInterval":           s.SamplingInterval,
			"MonitoredItemCount":         s.MonitoredItemCount,
			"MaxMonitoredItemCount":      s.MaxMonitoredItemCount,
			"DisabledMonitoredItemCount": s.DisabledMonitoredItemCount,
		}
	}}

// structureText is a LocalizedText as the adapters print it.
func structureText(l *ua.LocalizedText) map[string]any {
	if l == nil {
		l = &ua.LocalizedText{}
	}
	return map[string]any{"locale": l.Locale, "text": l.Text}
}

// peerStructure is a Structure as the peer decoded it.
type peerStructure struct {
	DataType string         `json:"dataType"`
	Fields   map[string]any `json:"fields"`
}

// check: the peer decoded the Structure s, with every field of its DataType
// and no other.
func (o structureOf[T]) check(t *testing.T, what string, got *peerStructure, s *T) {
	t.Helper()
	if got == nil {
		t.Fatalf("%s: the peer declares structured-values and has no structure of it", what)
	}
	if n, err := ua.ParseNodeID(got.DataType); err != nil || !n.Equal(ns0(o.dataType)) {
		t.Errorf("%s: the peer decoded the DataType %q (%v), want i=%d", what, got.DataType, err, o.dataType)
	}
	text, err := json.Marshal(o.fields(s))
	var want map[string]any
	if err == nil {
		err = json.Unmarshal(text, &want)
	}
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	if !reflect.DeepEqual(got.Fields, want) {
		t.Errorf("%s: the peer decoded %v, want %v", what, got.Fields, want)
	}
}

// readStructures returns the Structure, or the array of them, that is the
// Value of a node, decoded from the encoding the peer has of it. They are also
// what the peer decoded, unless it prints no fields (noFields).
func readStructures[T any](t *testing.T, p unitPeer, endpoint string, node *ua.NodeID, of structureOf[T]) []*T {
	t.Helper()
	op := "read"
	if p.codec {
		op = "codec"
	}
	result := p.run(t, endpoint, op, "--node", node.String())
	var items []struct {
		StatusCode statusCodeObj   `json:"statusCode"`
		Value      json.RawMessage `json:"value"`
		Binary     []byte          `json:"binary"` // the Variant
	}
	// The success of codec is that of the JSON document, not of the Read.
	if err := json.Unmarshal(result.Results, &items); err != nil || len(items) != 1 || !statusCodeIs(items[0].StatusCode, ua.StatusOK) {
		t.Fatalf("%s %s: %v serviceResult=%s error=%s: %s", op, node, err, result.ServiceResult, result.Error, result.Results)
	}
	var bodies []struct {
		Encoding  string         `json:"encoding"`
		Body      string         `json:"body"`
		Structure *peerStructure `json:"structure"`
	}
	raw := items[0].Value
	if !strings.HasPrefix(strings.TrimSpace(string(raw)), "[") {
		raw = slices.Concat(json.RawMessage("["), raw, json.RawMessage("]"))
	}
	if err := json.Unmarshal(raw, &bodies); err != nil {
		t.Fatalf("%s %s: %v: %s", op, node, err, items[0].Value)
	}
	check := func(out []*T) []*T {
		t.Helper()
		if p.noFields {
			return out
		}
		if len(bodies) != len(out) {
			t.Fatalf("%s %s: %d Structures in the value, %d in its encoding: %s", op, node, len(bodies), len(out), result.Results)
		}
		for i, s := range out {
			of.check(t, fmt.Sprintf("%s %s [%d]", op, node, i), bodies[i].Structure, s)
		}
		return out
	}
	var out []*T
	if p.codec {
		var v ua.Variant
		if _, err := v.Decode(items[0].Binary); err != nil {
			t.Fatalf("codec %s: %v: %s", node, err, result.Results)
		}
		eos, ok := v.Value().([]*ua.ExtensionObject)
		if eo, scalar := v.Value().(*ua.ExtensionObject); scalar {
			eos, ok = []*ua.ExtensionObject{eo}, true
		}
		for _, eo := range eos {
			s, typed := eo.Value.(*T)
			ok = ok && typed
			out = append(out, s)
		}
		if !ok {
			t.Fatalf("codec %s: %T is not of the type %T: %s", node, v.Value(), out, result.Results)
		}
		return check(out)
	}
	for _, b := range bodies {
		body, err := base64.StdEncoding.DecodeString(b.Body)
		s := new(T)
		if err == nil {
			_, err = ua.Decode(body, s)
		}
		if err != nil || b.Encoding != "binary" {
			t.Fatalf("read %s: %v: %s", node, err, items[0].Value)
		}
		out = append(out, s)
	}
	return check(out)
}

// requireStructures gates on the operation readStructures uses and, but for a
// peer with noFields, on the fields of a Structure in its results.
func (p unitPeer) requireStructures(t *testing.T) {
	t.Helper()
	requireAdapterOp(t, p.env, p.image, "read")
	if p.codec {
		requireAdapterOp(t, p.env, p.image, "codec")
	}
	if !p.noFields {
		requireAdapterClientFeature(t, p.env, p.image, "structured-values")
		return
	}
	if caps, _ := imageCapabilities(t, p.env, p.image); slices.Contains(caps.ClientFeatures, "structured-values") {
		t.Fatal("the adapter declares structured-values: this test is to assert the fields it prints")
	}
}

func ns0(n uint32) *ua.NodeID { return ua.NewNumericNodeID(0, n) }

// assertViewsFolder: the Root has the Views Object, "the browse entry point
// for Views" (Part 5 §8.2.3).
func (p unitPeer) assertViewsFolder(t *testing.T) {
	requireAdapterOp(t, p.env, p.image, "browse")
	endpoint, _ := startGoServerWithOptions(t)
	assertRef(t, p.browse(t, endpoint, ns0(id.RootFolder)), id.Organizes, ns0(id.ViewsFolder), &ua.QualifiedName{Name: "Views"}, "Object")
	for _, r := range p.browse(t, endpoint, ns0(id.ViewsFolder)) {
		if r.NodeClass != "View" {
			t.Errorf("the Views folder of a server without a View has %+v", r)
		}
	}
}

// assertLocations: the Objects folder has the Locations Object, which
// organizes the Objects of the application that are locations (Part 5
// §8.2.12).
func (p unitPeer) assertLocations(t *testing.T) {
	requireAdapterOp(t, p.env, p.image, "browse")
	endpoint, srv := startGoServerWithOptions(t)
	ns := unitsNamespace(t, srv)
	plant := server.NewFolderNode(ua.NewStringNodeID(ns.ID(), "Units.Plant"), "Plant")
	ns.AddNode(plant)
	srv.Node(ns0(id.Locations)).AddRef(plant, id.Organizes, true)

	assertRef(t, p.browse(t, endpoint, ns0(id.ObjectsFolder)), id.Organizes, ns0(id.Locations), &ua.QualifiedName{Name: "Locations"}, "Object")
	refs := p.browse(t, endpoint, ns0(id.Locations))
	name, err := plant.Attribute(ua.AttributeIDBrowseName)
	if err != nil {
		t.Fatalf("BrowseName of the location: %v", err)
	}
	assertRef(t, refs, id.Organizes, plant.ID(), name.Value.Value.Value().(*ua.QualifiedName), "Object")
	if len(refs) != 1 {
		t.Errorf("the Locations folder has %+v, want the one location", refs)
	}
}

// assertNamespaceMetadata: the Namespaces Object has a NamespaceMetadata
// Object with the Mandatory Properties for every namespace of the
// NamespaceArray, and the static NodeIds of a model are those its NodeSet has
// (Part 5 §6.3.13 Table 22, §6.3.14).
func (p unitPeer) assertNamespaceMetadata(t *testing.T) {
	requireAdapterOp(t, p.env, p.image, "read")
	requireAdapterOp(t, p.env, p.image, "browse")
	endpoint, srv := startGoServerWithOptions(t)
	importUnitsModel(t, srv)
	di, err := os.ReadFile(unitsDIFile)
	if err == nil {
		err = srv.ImportNodeSetXML(di)
	}
	if err != nil {
		t.Fatalf("import OPC 10000-100: %v", err)
	}

	properties := []string{"NamespaceUri", "NamespaceVersion", "NamespacePublicationDate", "IsNamespaceSubset",
		"StaticNodeIdTypes", "StaticNumericNodeIdRange", "StaticStringNodeIdPattern"}
	type metadata struct {
		version, pattern string
		published        json.RawMessage
		subset           bool
		types            []int32
		ranges           []string
	}
	got := map[string]metadata{}
	for _, r := range p.browse(t, endpoint, ns0(id.ServerNamespaces)) {
		obj, err := ua.ParseNodeID(r.NodeID)
		if err != nil {
			t.Fatalf("browse: %v: %+v", err, r)
		}
		if !r.is(id.HasComponent, obj) {
			continue
		}
		nodes := make([]*ua.NodeID, len(properties))
		for _, prop := range p.browse(t, endpoint, obj) {
			n, err := ua.ParseNodeID(prop.NodeID)
			if err != nil {
				t.Fatalf("browse: %v: %+v", err, prop)
			}
			if i := slices.Index(properties, prop.BrowseName.Name); i >= 0 && prop.BrowseName.NS == 0 && prop.is(id.HasProperty, n) {
				nodes[i] = n
			}
		}
		if i := slices.Index(nodes, nil); i >= 0 {
			t.Fatalf("the metadata %s has no Property %s", r.BrowseName.Name, properties[i])
		}
		values := p.read(t, endpoint, nodes...)
		// A null String and a null array are printed as null.
		var uri string
		m := metadata{published: values[2]}
		for i, dst := range []any{&uri, &m.version, nil, &m.subset, &m.types, &m.ranges, &m.pattern} {
			if dst == nil {
				continue
			}
			if err := json.Unmarshal(values[i], dst); err != nil {
				t.Fatalf("%s of %s: %v: %s", properties[i], r.BrowseName.Name, err, values[i])
			}
		}
		if _, twice := got[uri]; twice {
			t.Errorf("two NamespaceMetadata Objects of %s", uri)
		}
		got[uri] = m
	}

	var uris []string
	if v := p.read(t, endpoint, ns0(id.ServerNamespaceArray))[0]; json.Unmarshal(v, &uris) != nil {
		t.Fatalf("NamespaceArray: %s", v)
	}
	for _, uri := range uris {
		if _, ok := got[uri]; !ok {
			t.Errorf("no NamespaceMetadata of %s", uri)
		}
	}
	if len(got) != len(uris) {
		t.Errorf("%d NamespaceMetadata Objects, the NamespaceArray has %v", len(got), uris)
	}

	numeric := []int32{int32(ua.IDTypeNumeric)}
	if m := got["http://opcfoundation.org/UA/"]; !slices.Equal(m.types, numeric) || len(m.ranges) == 0 {
		t.Errorf("namespace 0: %+v", m)
	}
	if m := got[unitsDIURI]; !slices.Equal(m.types, numeric) || !slices.Equal(m.ranges, []string{"1:2147483647"}) || m.version == "" {
		t.Errorf("OPC 10000-100: %+v", m)
	}
	// A NodeSet without NamespaceMetadata promises no static NodeIds, nor does
	// a namespace of the program.
	m := got[unitsModelURI]
	var published string
	if err := json.Unmarshal(m.published, &published); err != nil {
		t.Errorf("NamespacePublicationDate %s: %v", m.published, err)
	} else if d, err := time.Parse(time.RFC3339Nano, published); err != nil || !d.Equal(time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("NamespacePublicationDate %s (%v)", published, err)
	}
	if m.version != "1.2.0" || !m.subset || len(m.types) != 0 || len(m.ranges) != 0 || m.pattern != "" {
		t.Errorf("the model: %+v", m)
	}
	if m := got[interopNamespaceURI]; m.version != "" || m.subset || len(m.types) != 0 || len(m.ranges) != 0 || m.pattern != "" {
		t.Errorf("the namespace of the program: %+v", m)
	}
}

// assertCustomTypes: custom types of each class, and an EventType, are
// exposed with their full inheritance tree: HasSubtype References lead from
// the root of the type hierarchies to them (ConformanceUnit Base Info Custom
// Type System, Part 5 §8.2.6 to §8.2.10). The operations of the adapters
// follow hierarchical References, so not HasEncoding.
func (p unitPeer) assertCustomTypes(t *testing.T) {
	requireAdapterOp(t, p.env, p.image, "browse")
	endpoint, srv := startGoServerWithOptions(t)
	ns := importUnitsModel(t, srv)
	type node struct {
		ns   uint16
		id   uint32
		name string
	}
	browsed := map[string][]unitRef{}
	for _, tc := range []struct {
		class string
		chain []node
	}{
		{"ObjectType", []node{{0, id.BaseObjectType, "BaseObjectType"}, {ns, 1010, "DeviceType"}, {ns, 1011, "PumpType"}}},
		{"ObjectType", []node{{0, id.BaseObjectType, "BaseObjectType"}, {0, id.BaseEventType, "BaseEventType"},
			{0, id.SystemEventType, "SystemEventType"}, {ns, 2050, "PumpEventType"}, {ns, 2051, "PumpStoppedEventType"}}},
		{"VariableType", []node{{0, id.BaseVariableType, "BaseVariableType"}, {0, id.BaseDataVariableType, "BaseDataVariableType"},
			{0, id.DataItemType, "DataItemType"}, {0, id.BaseAnalogType, "BaseAnalogType"}, {0, id.AnalogUnitType, "AnalogUnitType"},
			{ns, 2020, "FlowType"}, {ns, 2021, "WaterFlowType"}}},
		{"ReferenceType", []node{{0, id.References, "References"}, {0, id.HierarchicalReferences, "HierarchicalReferences"},
			{ns, 2000, "Feeds"}, {ns, 2001, "FeedsWater"}}},
		{"DataType", []node{{0, id.BaseDataType, "BaseDataType"}, {0, id.Structure, "Structure"}, {ns, 2030, "Base"}, {ns, 2031, "Setting"}}},
	} {
		for i, sub := range tc.chain[1:] {
			super := ua.NewNumericNodeID(tc.chain[i].ns, tc.chain[i].id)
			refs, ok := browsed[super.String()]
			if !ok {
				refs = p.browse(t, endpoint, super)
				browsed[super.String()] = refs
			}
			assertRef(t, refs, id.HasSubtype, ua.NewNumericNodeID(sub.ns, sub.id), &ua.QualifiedName{NamespaceIndex: sub.ns, Name: sub.name}, tc.class)
		}
	}
}

// assertEngineeringUnits: the EngineeringUnits Property of a Variable is an
// EUInformation, of the UN/CEFACT units or of another namespaceUri (Part 8
// §5.6.4).
func (p unitPeer) assertEngineeringUnits(t *testing.T) {
	requireAdapterOp(t, p.env, p.image, "browse")
	p.requireStructures(t)
	endpoint, srv := startGoServerWithOptions(t)
	model, ns := importUnitsModel(t, srv), unitsNamespace(t, srv)
	const cefact = "http://www.opcfoundation.org/UA/units/un/cefact"

	own := ua.EUInformation{NamespaceURI: "urn:otfabric:go-opcua:interop:own-units", UnitID: -1,
		DisplayName: ua.NewLocalizedText("pc/min"), Description: ua.NewLocalizedText("pieces per minute")}
	rate := ns.AddNewVariableStringNode("Units.Rate", float64(3))
	ns.Objects().AddRef(rate, id.HasComponent, true)
	prop := server.NewVariableNode(ua.NewStringNodeID(ns.ID(), "Units.Rate.EngineeringUnits"), "EngineeringUnits", ua.NewExtensionObject(&own))
	for attr, v := range map[ua.AttributeID]any{
		ua.AttributeIDBrowseName: &ua.QualifiedName{Name: "EngineeringUnits"},
		ua.AttributeIDDataType:   ua.NewNumericExpandedNodeID(0, id.EUInformation),
	} {
		if err := prop.SetAttribute(attr, server.DataValueFromValue(v)); err != nil {
			t.Fatalf("the Property: %v", err)
		}
	}
	ns.AddNode(prop)
	rate.AddRef(prop, id.HasProperty, true)

	for _, tc := range []struct {
		variable, property *ua.NodeID
		want               ua.EUInformation
	}{
		// The UN/CEFACT code BAR (Part 8 §5.6.4.2).
		{ua.NewNumericNodeID(model, 3000), ua.NewNumericNodeID(model, 3001), ua.EUInformation{NamespaceURI: cefact, UnitID: 4342098,
			DisplayName: ua.NewLocalizedText("bar"), Description: ua.NewLocalizedText("bar [unit of pressure]")}},
		// "The EUInformation.namespaceUri will indicate the alternate namespace."
		{rate.ID(), prop.ID(), own},
	} {
		assertRef(t, p.browse(t, endpoint, tc.variable), id.HasProperty, tc.property, &ua.QualifiedName{Name: "EngineeringUnits"}, "Variable")
		got := readStructures(t, p, endpoint, tc.property, euInformation)
		if len(got) != 1 || got[0].DisplayName == nil || got[0].Description == nil {
			t.Fatalf("EngineeringUnits of %s: %+v", tc.variable, got)
		}
		if g, w := got[0], tc.want; g.NamespaceURI != w.NamespaceURI || g.UnitID != w.UnitID ||
			g.DisplayName.Text != w.DisplayName.Text || g.Description.Text != w.Description.Text {
			t.Errorf("EngineeringUnits of %s: %q %d %q %q, want %+v", tc.variable, g.NamespaceURI, g.UnitID, g.DisplayName.Text, g.Description.Text, w)
		}
	}
}

// assertEstimatedReturnTime: the EstimatedReturnTime of the Server Object is
// the time at which the server expects to be Running again, and null while it
// is (Part 5 §6.3.1, §9.4).
func (p unitPeer) assertEstimatedReturnTime(t *testing.T) {
	requireAdapterOp(t, p.env, p.image, "read")
	endpoint, srv := startGoServerWithOptions(t)
	back := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	check := func(state ua.ServerState) {
		t.Helper()
		v := p.read(t, endpoint, ns0(id.ServerServerStatusState), ns0(id.ServerEstimatedReturnTime))
		if n, err := diagnosticsUint(v[0]); err != nil || n != uint64(state) {
			t.Errorf("State %s (%v), want %d", v[0], err, state)
		}
		// The null DateTime is null, or the first day the stack can show.
		got, null := string(v[1]), false
		var text string
		if got == "null" {
			null = true
		} else if err := json.Unmarshal(v[1], &text); err != nil {
			t.Fatalf("EstimatedReturnTime %s: %v", v[1], err)
		}
		null = null || strings.HasPrefix(text, "0001-01-01") || strings.HasPrefix(text, "1601-01-01")
		if state == ua.ServerStateRunning {
			if !null {
				t.Errorf("EstimatedReturnTime %s while Running, want null", got)
			}
			return
		}
		if d, err := time.Parse(time.RFC3339Nano, text); err != nil || !d.Equal(back) {
			t.Errorf("EstimatedReturnTime %s (%v), want %s", got, err, back)
		}
	}
	check(ua.ServerStateRunning)
	srv.SetServerState(server.ServerStateChange{State: ua.ServerStateSuspended, EstimatedReturnTime: back})
	check(ua.ServerStateSuspended)
	srv.SetServerState(server.ServerStateChange{State: ua.ServerStateRunning, EstimatedReturnTime: back})
	check(ua.ServerStateRunning)
}

// assertSamplingIntervals: while a peer client monitors a Variable with a
// sampling interval, the SamplingIntervalDiagnosticsArray a second one reads
// has the entry of the interval (Part 5 §6.3.3, §12.8).
func (p unitPeer) assertSamplingIntervals(t *testing.T) {
	requireAdapterOp(t, p.env, p.image, "subscribe")
	p.requireStructures(t)
	endpoint, srv := startGoServerWithOptions(t)
	ns := unitsNamespace(t, srv)
	node := ns.AddNewVariableStringNode("Units.Sampled", int32(0))
	ns.Objects().AddRef(node, id.HasComponent, true)
	c := dialClient(t, endpoint)
	const interval = 350.0

	// The subscription ends with the third notification, the second change.
	var sub adapterResult
	done := make(chan struct{})
	go func() {
		defer close(done)
		sub = p.run(t, endpoint, "subscribe", "--node", unitsNodeID("Units.Sampled"), "--notifications", "3", "--timeout-ms", "25000",
			"--publishing-interval-ms", "200", "--sampling-interval-ms", fmt.Sprint(interval))
	}()
	defer func() {
		for v := int32(1); ; v++ {
			select {
			case <-done:
				if !sub.Success {
					t.Errorf("subscribe: serviceResult=%s error=%s: %s", sub.ServiceResult, sub.Error, sub.Results)
				}
				return
			case <-time.After(400 * time.Millisecond):
				if st := ns.SetAttribute(node.ID(), ua.AttributeIDValue, server.DataValueFromValue(v)); st != ua.StatusOK {
					t.Errorf("set the Variable: %v", st)
				}
			}
		}
	}()
	entry := func(all []*ua.SamplingIntervalDiagnosticsDataType) *ua.SamplingIntervalDiagnosticsDataType {
		i := slices.IndexFunc(all, func(d *ua.SamplingIntervalDiagnosticsDataType) bool { return d.SamplingInterval == interval })
		if i < 0 {
			return nil
		}
		return all[i]
	}
	for monitored := false; !monitored; {
		all, err := c.SamplingIntervalDiagnostics(t.Context())
		if err != nil {
			t.Fatalf("SamplingIntervalDiagnostics: %v", err)
		}
		monitored = entry(all) != nil
		select {
		case <-done:
			t.Fatal("the peer's subscription ended before its item was in the SamplingIntervalDiagnosticsArray")
		case <-time.After(50 * time.Millisecond):
		}
	}
	all := readStructures(t, p, endpoint, ns0(id.ServerServerDiagnosticsSamplingIntervalDiagnosticsArray), samplingIntervalDiagnostics)
	d := entry(all)
	if d == nil {
		t.Fatalf("no entry of %v ms in %+v", interval, all)
	}
	if d.MonitoredItemCount != 1 || d.MaxMonitoredItemCount != 1 || d.DisabledMonitoredItemCount != 0 {
		t.Errorf("the entry of one item: %+v", d)
	}
}
