// SPDX-License-Identifier: MIT

// Example method_server is a server with a Method: square of the Object
// Calculator. Example method calls it.
//
//	go run ./examples/pki
//	go run ./examples/server/method_server
//	go run ./examples/method
package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"

	"github.com/otfabric/go-opcua/examples/internal/setup"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

func main() {
	flags := setup.ServerFlags(flag.CommandLine)
	flag.Parse()
	log.SetFlags(0)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	s, err := flags.New()
	if err != nil {
		log.Fatal(err)
	}
	addCalculator(s)
	if err := s.Start(ctx); err != nil {
		log.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	log.Print("listening on ", s.URLs(), ", press CTRL-C to exit")
	<-ctx.Done()
}

// nsURI is the namespace of the nodes; clients look its index up.
const nsURI = "http://example.com/method-server"

func addCalculator(s *server.Server) {
	ns := server.NewNodeNameSpace(s, nsURI)
	nsIdx := ns.ID()
	log.Printf("custom namespace at index %d", nsIdx)

	objectID := ua.NewStringNodeID(nsIdx, "Calculator")
	methodID := ua.NewStringNodeID(nsIdx, "square")

	// The Calculator object owns the method.
	objNode := server.NewFolderNode(objectID, "Calculator")
	ns.AddNode(objNode)
	s.Node(ua.NewNumericNodeID(0, id.ObjectsFolder)).AddRef(objNode, id.Organizes, true)

	// The method node. Its NodeClass must be Method.
	methodNode := server.NewFolderNode(methodID, "square")
	methodNode.SetNodeClass(ua.NodeClassMethod)
	ns.AddNode(methodNode)
	objNode.AddRef(methodNode, id.HasComponent, true)

	// Expose the method signature via InputArguments/OutputArguments properties
	// so that Client.MethodArguments can report it and the server checks the
	// arguments of a call.
	if err := methodNode.SetMethodArguments(
		[]*ua.Argument{{
			Name:        "n",
			DataType:    ua.NewNumericNodeID(0, id.Int64),
			ValueRank:   -1,
			Description: ua.NewLocalizedText("value to square"),
		}},
		[]*ua.Argument{{
			Name:        "result",
			DataType:    ua.NewNumericNodeID(0, id.Int64),
			ValueRank:   -1,
			Description: ua.NewLocalizedText("n squared"),
		}},
	); err != nil {
		log.Fatalf("method arguments: %v", err)
	}

	// Register the handler: square returns n*n.
	s.RegisterMethod(objectID, methodID,
		func(ctx context.Context, oID, mID *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
			n := args[0].Int() // the server has checked the arguments
			return []*ua.Variant{ua.MustVariant(n * n)}, ua.StatusOK
		})
}
