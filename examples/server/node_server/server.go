// SPDX-License-Identifier: MIT

// Example node_server has the Variables of a NodeNameSpace: values, functions,
// and the access levels of a Variable.
//
//	go run ./examples/pki
//	go run ./examples/server/node_server
package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"time"

	"github.com/otfabric/go-opcua/examples/internal/setup"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/server/attrs"
	"github.com/otfabric/go-opcua/ua"
)

func main() {
	flags := setup.ServerFlags(flag.CommandLine)
	flag.Parse()
	log.SetFlags(0)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	// The flags give the endpoints, the certificates and the users (examples/internal/setup).
	// When the server is created, it will automatically create namespace 0 and populate it with
	// the core opc ua nodes.
	s, err := flags.New()
	if err != nil {
		log.Fatalf("Error creating server: %s", err)
	}

	// Start the server
	// Note that you can add namespaces before or after starting the server.
	if err := s.Start(ctx); err != nil {
		log.Fatalf("Error starting server, exiting: %s", err)
	}
	defer func() { _ = s.Close() }()

	// The Objects folder of the server, where clients look for nodes.
	rootObjNode := s.Node(ua.NewNumericNodeID(0, id.ObjectsFolder))

	// Now we'll add a node namespace.  This is a more traditional way to add nodes to the server
	// and is more in line with the opc ua node model, but may be more cumbersome for some use cases.
	nodeNS := server.NewNodeNameSpace(s, "NodeNamespace")
	log.Printf("Node Namespace added at index %d", nodeNS.ID())

	// add the reference for this namespace's root object folder to the server's root object folder
	// but you can add a reference to whatever node(s) you need
	nnsObj := nodeNS.Objects()
	rootObjNode.AddRef(nnsObj, id.HasComponent, true)

	// Create some nodes for it.  Here we are using the AddNewVariableNode utility function to create a new variable node
	// with an integer node ID that is automatically assigned. (ns=<namespace id>,s=<auto assigned>)
	// be sure to add the reference to the node somewhere if desired, or clients won't be able to browse it.
	var1 := nodeNS.AddNewVariableNode("TestVar1", float32(123.45))
	nnsObj.AddRef(var1, id.HasComponent, true)

	// This node will have a string node id (ns=<namespace id>,s=TestVar2)
	// your variable node's value can also return a ua.Variant from a function if you want to update the value dynamically
	// here we are just incrementing a counter every time the value is read.
	var2Value := int32(0)
	var2 := nodeNS.AddNewVariableStringNode("TestVar2", func() *ua.DataValue { var2Value++; return server.DataValueFromValue(var2Value) })
	nnsObj.AddRef(var2, id.HasComponent, true)

	// Now we'll add a node from scratch.  This is a more manual way to add nodes to the server and gives you full
	// control, but you'll have to build the node up with the correct attributes and references and then reference it from
	// the parent node in the namespace if applicable.
	var3 := server.NewNode(
		ua.NewNumericNodeID(nodeNS.ID(), 12345), // you can use whatever node id you want here, whether it's numeric, string, guid, etc...
		map[ua.AttributeID]*ua.DataValue{
			ua.AttributeIDBrowseName: server.DataValueFromValue(attrs.BrowseName("MyBrowseName")),
			ua.AttributeIDNodeClass:  server.DataValueFromValue(uint32(ua.NodeClassVariable)),
		},
		nil,
		func() *ua.DataValue { return server.DataValueFromValue(12.34) },
	)
	nodeNS.AddNode(var3)
	nnsObj.AddRef(var3, id.HasComponent, true)

	var4 := server.NewNode(
		ua.NewNumericNodeID(nodeNS.ID(), 100), // you can use whatever node id you want here, whether it's numeric, string, guid, etc...
		map[ua.AttributeID]*ua.DataValue{
			ua.AttributeIDAccessLevel:     server.DataValueFromValue(byte(ua.AccessLevelTypeCurrentRead | ua.AccessLevelTypeCurrentWrite)),
			ua.AttributeIDUserAccessLevel: server.DataValueFromValue(byte(ua.AccessLevelTypeCurrentRead | ua.AccessLevelTypeCurrentWrite)),
			ua.AttributeIDBrowseName:      server.DataValueFromValue(attrs.BrowseName("ReadWriteVariable")),
			ua.AttributeIDNodeClass:       server.DataValueFromValue(uint32(ua.NodeClassVariable)),
		},
		nil,
		func() *ua.DataValue { return server.DataValueFromValue(12.34) },
	)
	nodeNS.AddNode(var4)
	nnsObj.AddRef(var4, id.HasComponent, true)

	var5 := server.NewNode(
		ua.NewNumericNodeID(nodeNS.ID(), 105), // you can use whatever node id you want here, whether it's numeric, string, guid, etc...
		map[ua.AttributeID]*ua.DataValue{
			ua.AttributeIDAccessLevel:     server.DataValueFromValue(byte(ua.AccessLevelTypeCurrentRead)),
			ua.AttributeIDUserAccessLevel: server.DataValueFromValue(byte(ua.AccessLevelTypeCurrentRead)),
			ua.AttributeIDBrowseName:      server.DataValueFromValue(attrs.BrowseName("ReadOnlyVariable")),
			ua.AttributeIDNodeClass:       server.DataValueFromValue(uint32(ua.NodeClassVariable)),
		},
		nil,
		func() *ua.DataValue { return server.DataValueFromValue(9.87) },
	)
	nodeNS.AddNode(var5)
	nnsObj.AddRef(var5, id.HasComponent, true)

	var6 := server.NewNode(
		ua.NewNumericNodeID(nodeNS.ID(), 102), // you can use whatever node id you want here, whether it's numeric, string, guid, etc...
		map[ua.AttributeID]*ua.DataValue{
			ua.AttributeIDAccessLevel:     server.DataValueFromValue(byte(ua.AccessLevelTypeNone)),
			ua.AttributeIDUserAccessLevel: server.DataValueFromValue(byte(ua.AccessLevelTypeNone)),
			ua.AttributeIDBrowseName:      server.DataValueFromValue(attrs.BrowseName("NoAccessVariable")),
			ua.AttributeIDNodeClass:       server.DataValueFromValue(uint32(ua.NodeClassVariable)),
		},
		nil,
		func() *ua.DataValue { return server.DataValueFromValue(9.87) },
	)
	nodeNS.AddNode(var6)
	nnsObj.AddRef(var6, id.HasComponent, true)

	// simulate a background process updating the data in the namespace.
	go func() {
		updates := 0
		num := 42
		time.Sleep(time.Second * 10)
		for {
			updates++
			num++

			// get the current value of the variable
			lastValue := var1.Value().Value.Value().(float32)
			// and change it
			lastValue += 1

			// wrap the new value in a DataValue and use that to update the Value attribute of the node
			val := ua.DataValue{
				Value:           ua.MustVariant(lastValue),
				SourceTimestamp: time.Now(),
				EncodingMask:    ua.DataValueValue | ua.DataValueSourceTimestamp,
			}
			_ = var1.SetAttribute(ua.AttributeIDValue, &val)

			// we also need to let the node namespace know that the value has changed so it can trigger the change notification
			// and send the updated value to any subscribed clients.
			nodeNS.ChangeNotification(var1.ID())

			time.Sleep(time.Second)
		}
	}()

	// simulate monitoring one of the namespaces for change events.
	// this is how you would be notified when a write to a node
	// occurs through the opc ua server
	go func() {
		for {
			changedID := <-nodeNS.ExternalNotification
			node := nodeNS.Node(changedID)
			value := node.Value().Value.Value()
			log.Printf("%s changed to %v", changedID.String(), value)
		}
	}()

	log.Print("listening on ", s.URLs(), ", press CTRL-C to exit")
	<-ctx.Done()
	log.Printf("Shutting down the server...")
}
