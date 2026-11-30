// SPDX-License-Identifier: MIT

// Example serverstatus demonstrates server introspection helpers:
// ServerStatus (the ServerStatusDataType from node i=2256), NamespaceArray
// (the server's namespace table), and FindNamespace (resolve a namespace URI
// to its index).
//
// Usage:
//
//	go run ./examples/serverstatus
//	go run ./examples/serverstatus -find "http://opcfoundation.org/UA/"
package main

import (
	"context"
	"flag"
	"log"

	"github.com/otfabric/go-opcua/examples/internal/setup"
)

func main() {
	var (
		find = flag.String("find", "", "namespace URI to resolve to an index")
	)
	conn := setup.ClientFlags(flag.CommandLine)
	flag.Parse()
	log.SetFlags(0)

	ctx := context.Background()

	c := conn.MustConnect(ctx)
	defer func() { _ = c.Close(ctx) }()

	// ServerStatus reads the ServerStatusDataType (node i=2256).
	status, err := c.ServerStatus(ctx)
	if err != nil {
		log.Fatalf("ServerStatus failed: %v", err)
	}
	log.Printf("State:       %v", status.State)
	log.Printf("StartTime:   %v", status.StartTime)
	log.Printf("CurrentTime: %v", status.CurrentTime)
	if status.BuildInfo != nil {
		log.Printf("Product:     %s %s", status.BuildInfo.ProductName, status.BuildInfo.SoftwareVersion)
		log.Printf("Manufacturer:%s", status.BuildInfo.ManufacturerName)
	}

	// NamespaceArray returns the server's namespace table (index = position).
	nss, err := c.NamespaceArray(ctx)
	if err != nil {
		log.Fatalf("NamespaceArray failed: %v", err)
	}
	log.Printf("Namespaces (%d):", len(nss))
	for i, uri := range nss {
		log.Printf("  [%d] %s", i, uri)
	}

	// FindNamespace resolves a namespace URI to its index.
	if *find != "" {
		idx, err := c.FindNamespace(ctx, *find)
		if err != nil {
			log.Fatalf("FindNamespace(%q) failed: %v", *find, err)
		}
		log.Printf("FindNamespace(%q) = %d", *find, idx)
	}
}
