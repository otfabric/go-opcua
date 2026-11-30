// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"fmt"
	"log"

	"github.com/otfabric/go-opcua/internal/testutil/examplekit"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

const pumpNodeSet = `<UANodeSet xmlns="http://opcfoundation.org/UA/2011/03/UANodeSet.xsd">
  <NamespaceUris><Uri>urn:example:pump</Uri></NamespaceUris>
  <Aliases><Alias Alias="Double">i=11</Alias></Aliases>
  <UAObject NodeId="ns=1;i=1" BrowseName="1:Pump">
    <DisplayName>Pump</DisplayName>
    <References>
      <Reference ReferenceType="i=40">i=61</Reference>
      <Reference ReferenceType="i=35" IsForward="false">i=85</Reference>
    </References>
  </UAObject>
  <UAVariable NodeId="ns=1;i=2" BrowseName="1:Flow" DataType="Double" ParentNodeId="ns=1;i=1">
    <DisplayName>Flow</DisplayName>
    <References>
      <Reference ReferenceType="i=40">i=63</Reference>
      <Reference ReferenceType="i=47" IsForward="false">ns=1;i=1</Reference>
    </References>
  </UAVariable>
</UANodeSet>`

// The nodes of a NodeSet2 document. The namespace indexes of the document become
// those of the server, so the client asks for the index by the URI.
func ExampleServer_ImportNodeSetXML() {
	plant := examplekit.New()
	if err := plant.Server.ImportNodeSetXML([]byte(pumpNodeSet)); err != nil {
		log.Fatal(err)
	}
	flow := plant.Server.Node(ua.NewNumericNodeID(namespaceIndex(plant.Server, "urn:example:pump"), 2))
	if err := flow.SetAttribute(ua.AttributeIDValue, server.DataValueFromValue(12.5)); err != nil {
		log.Fatal(err)
	}
	plant.Start()
	defer plant.Close()
	c, ctx := plant.Connect(), context.Background()

	ns, err := c.FindNamespace(ctx, "urn:example:pump")
	if err != nil {
		log.Fatal(err)
	}
	n, err := c.NodeFromPathInNamespace(ctx, ns, "Pump.Flow")
	if err != nil {
		log.Fatal(err)
	}
	v, err := c.ReadValue(ctx, n.ID)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(v.Value.Value())
	// Output: 12.5
}

func namespaceIndex(srv *server.Server, uri string) uint16 {
	for _, ns := range srv.Namespaces() {
		if ns.Name() == uri {
			return ns.ID()
		}
	}
	return 0
}
