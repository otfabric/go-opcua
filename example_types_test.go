// SPDX-License-Identifier: MIT

package opcua_test

import (
	"context"
	"fmt"
	"log"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil/examplekit"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// A NodeSet with the Structure Point and a Variable of it.
const pointNodeSet = `<UANodeSet xmlns="http://opcfoundation.org/UA/2011/03/UANodeSet.xsd">
  <NamespaceUris><Uri>urn:example:geometry</Uri></NamespaceUris>
  <UADataType NodeId="ns=1;i=3001" BrowseName="1:Point">
    <DisplayName>Point</DisplayName>
    <References><Reference ReferenceType="i=45" IsForward="false">i=22</Reference></References>
    <Definition Name="1:Point"><Field Name="X" DataType="i=11"/><Field Name="Y" DataType="i=11"/></Definition>
  </UADataType>
  <UAObject NodeId="ns=1;i=5001" BrowseName="Default Binary">
    <DisplayName>Default Binary</DisplayName>
    <References>
      <Reference ReferenceType="i=38" IsForward="false">ns=1;i=3001</Reference>
      <Reference ReferenceType="i=40">i=76</Reference>
    </References>
  </UAObject>
  <UAVariable NodeId="ns=1;i=6001" BrowseName="1:Position" DataType="ns=1;i=3001">
    <DisplayName>Position</DisplayName>
    <References>
      <Reference ReferenceType="i=35" IsForward="false">i=85</Reference>
      <Reference ReferenceType="i=40">i=63</Reference>
    </References>
  </UAVariable>
</UANodeSet>`

// point is the Go type of the Structure, for the server. The client of the example
// has no Go type for it.
type point struct{ X, Y float64 }

// A client decodes Structures it has no Go type for from the DataTypeDefinition
// Attribute of the server. ua.RegisterExtensionObject registers a Go type instead.
func ExampleDynamicTypeDecoding() {
	plant := examplekit.New()
	if err := plant.Server.ImportNodeSetXML([]byte(pointNodeSet)); err != nil {
		log.Fatal(err)
	}
	plant.Start()
	defer plant.Close()
	c, ctx := plant.Connect(opcua.DynamicTypeDecoding(true)), context.Background()

	ns, err := c.FindNamespace(ctx, "urn:example:geometry")
	if err != nil {
		log.Fatal(err)
	}
	position := ua.NewNumericNodeID(ns, 6001)
	body, err := ua.Encode(&point{X: 1.5, Y: -2})
	if err != nil {
		log.Fatal(err)
	}
	if err := plant.Server.Node(position).SetAttribute(ua.AttributeIDValue, server.DataValueFromValue(&ua.ExtensionObject{
		EncodingMask: ua.ExtensionObjectBinary,
		TypeID:       ua.NewExpandedNodeID(ua.NewNumericNodeID(ns, 5001), "", 0),
		RawBody:      body,
	})); err != nil {
		log.Fatal(err)
	}

	v, err := c.ReadValue(ctx, position)
	if err != nil {
		log.Fatal(err)
	}
	s := v.Value.Value().(*ua.ExtensionObject).Value.(*ua.DynamicStructure)
	x, _ := s.Field("X")
	y, _ := s.Field("Y")
	fmt.Println(x, y)
	// Output: 1.5 -2
}
