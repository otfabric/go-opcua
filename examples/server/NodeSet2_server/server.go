// SPDX-License-Identifier: MIT

// Example NodeSet2_server is a server with the nodes of a companion
// specification, OPC 10000-100 (DI), from its NodeSet2 document.
//
//	go run ./examples/pki
//	go run ./examples/server/NodeSet2_server
package main

import (
	"context"
	_ "embed"
	"flag"
	"log"
	"os"
	"os/signal"

	"github.com/otfabric/go-opcua/examples/internal/setup"
)

//go:embed Opc.Ua.Di.NodeSet2.xml
var nodeSet []byte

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

	// The namespace indexes of the document become those of the server: look the
	// namespace up by its URI.
	if err := s.ImportNodeSetXML(nodeSet); err != nil {
		log.Fatalf("error importing nodeset: %v", err)
	}
	for _, ns := range s.Namespaces() {
		log.Printf("namespace %d: %s", ns.ID(), ns.Name())
	}

	// Start the server
	if err := s.Start(ctx); err != nil {
		log.Fatalf("Error starting server, exiting: %s", err)
	}
	defer func() { _ = s.Close() }()

	log.Print("listening on ", s.URLs(), ", press CTRL-C to exit")
	<-ctx.Done()
	log.Printf("Shutting down the server...")
}
