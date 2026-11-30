// SPDX-License-Identifier: MIT

// Example read demonstrates reading a node value from an OPC-UA server.
//
// It shows the high-level ReadValue / ReadValues helpers as well as the
// low-level Read service.
//
// Usage:
//
//	go run ./examples/read -node "ns=2;s=Temperature"
//	go run ./examples/read -node "ns=2;s=Temperature" -node2 "ns=0;i=2258"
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
		nodeID  = flag.String("node", "", "NodeID to read")
		nodeID2 = flag.String("node2", "", "optional second NodeID for the ReadValues demo")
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

	// High-level: ReadValue reads a single node's Value attribute and returns
	// the DataValue directly, without building a ReadRequest.
	dv, err := c.ReadValue(ctx, id)
	if err != nil {
		log.Fatalf("ReadValue failed: %s", err)
	}
	log.Printf("ReadValue: %v", dv.Value.Value())

	// High-level: ReadValues reads several nodes' Value attributes in one
	// round-trip and returns the results in order.
	ids := []*ua.NodeID{id}
	if *nodeID2 != "" {
		id2, err := ua.ParseNodeID(*nodeID2)
		if err != nil {
			log.Fatalf("invalid node2 id: %v", err)
		}
		ids = append(ids, id2)
	}
	dvs, err := c.ReadValues(ctx, ids...)
	if err != nil {
		log.Fatalf("ReadValues failed: %s", err)
	}
	for i, v := range dvs {
		log.Printf("ReadValues[%d] (%s): %v", i, ids[i], v.Value.Value())
	}

	// Low-level: for full control (MaxAge, timestamps, index ranges, ...) build
	// a ReadRequest and call Read. The client reconnects on its own; a call that
	// failed meanwhile is repeated by the application, or by the client with
	// opcua.WithRetryPolicy (examples/metrics).
	resp, err := c.Read(ctx, &ua.ReadRequest{
		MaxAge:             2000,
		NodesToRead:        []*ua.ReadValueID{{NodeID: id}},
		TimestampsToReturn: ua.TimestampsToReturnBoth,
	})
	if err != nil {
		log.Fatalf("Read failed: %s", err)
	}
	if st := resp.Results[0].Status; st != ua.StatusOK {
		log.Fatalf("Status not OK: %v", st)
	}
	log.Printf("%#v", resp.Results[0].Value.Value())
}
