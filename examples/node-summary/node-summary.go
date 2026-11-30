// SPDX-License-Identifier: MIT

// Example node-summary demonstrates Node.Summary, which reads all of a node's
// common attributes (NodeClass, BrowseName, DisplayName, Description, DataType,
// Value, AccessLevel, UserAccessLevel) in a single Read call and follows the
// HasTypeDefinition reference. This is the most efficient way to gather
// display-relevant information about a node.
//
// Usage:
//
//	go run ./examples/node-summary -node "ns=0;i=2258"
package main

import (
	"context"
	"flag"
	"log"

	"github.com/otfabric/go-opcua/examples/internal/setup"
	"github.com/otfabric/go-opcua/ua"
)

func main() {
	var (
		nodeID = flag.String("node", "ns=0;i=2258", "NodeID to summarize (default: Server CurrentTime)")
	)
	conn := setup.ClientFlags(flag.CommandLine)
	flag.Parse()
	log.SetFlags(0)

	ctx := context.Background()

	c := conn.MustConnect(ctx)
	defer func() { _ = c.Close(ctx) }()

	id, err := ua.ParseNodeID(*nodeID)
	if err != nil {
		log.Fatalf("invalid node id: %v", err)
	}

	s, err := c.Node(id).Summary(ctx)
	if err != nil {
		log.Fatalf("Summary failed: %v", err)
	}

	log.Printf("NodeID:          %s", s.NodeID)
	log.Printf("NodeClass:       %s", s.NodeClass)
	if s.BrowseName != nil {
		log.Printf("BrowseName:      %s", s.BrowseName.Name)
	}
	if s.DisplayName != nil {
		log.Printf("DisplayName:     %s", s.DisplayName.Text)
	}
	if s.Description != nil {
		log.Printf("Description:     %s", s.Description.Text)
	}
	if s.DataType != nil {
		log.Printf("DataType:        %s", s.DataType)
	}
	if s.Value != nil && s.Value.Value != nil {
		log.Printf("Value:           %v", s.Value.Value.Value())
	}
	log.Printf("AccessLevel:     %s", s.AccessLevel)
	log.Printf("UserAccessLevel: %s", s.UserAccessLevel)
	if s.TypeDefinition != nil {
		log.Printf("TypeDefinition:  %s", s.TypeDefinition)
	}
}
