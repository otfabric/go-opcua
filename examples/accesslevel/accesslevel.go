// SPDX-License-Identifier: MIT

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
		nodeID = flag.String("node", "", "NodeID to read")
	)
	conn := setup.ClientFlags(flag.CommandLine)
	flag.Parse()
	log.SetFlags(0)

	ctx := context.Background()

	c := conn.MustConnect(ctx)
	defer func() { _ = c.Close(ctx) }()

	id, err := ua.ParseNodeID(*nodeID)
	if err != nil {
		log.Fatal(err)
	}

	n := c.Node(id)
	accessLevel, err := n.AccessLevel(ctx)
	if err != nil {
		log.Fatal(err)
	}
	log.Print("AccessLevel: ", accessLevel)

	userAccessLevel, err := n.UserAccessLevel(ctx)
	if err != nil {
		log.Fatal(err)
	}
	log.Print("UserAccessLevel: ", userAccessLevel)

	v, err := n.Value(ctx)
	switch {
	case err != nil:
		log.Fatal(err)
	case v == nil:
		log.Print("v == nil")
	default:
		log.Print(v.Value())
	}
}
