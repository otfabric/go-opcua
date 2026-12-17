// SPDX-License-Identifier: MIT

// Example reconnect demonstrates the OPC-UA client's automatic reconnection
// feature. It connects to a server with auto-reconnect enabled and monitors
// the connection state. If the server goes down, the client will automatically
// attempt to reconnect at the configured interval.
//
// This example also shows how to handle reads during reconnection — the client
// returns errors while disconnected, and operations resume once reconnected.
//
// Usage:
//
//	go run ./examples/reconnect -node "ns=2;s=Temperature"
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/examples/internal/setup"
	"github.com/otfabric/go-opcua/ua"
)

func main() {
	var (
		nodeID   = flag.String("node", "ns=0;i=2258", "NodeID to read (default: Server CurrentTime)")
		interval = flag.Duration("reconnect-interval", 2*time.Second, "Interval between reconnect attempts")
	)
	conn := setup.ClientFlags(flag.CommandLine)
	flag.Parse()
	log.SetFlags(0)

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()

	// Create a client with auto-reconnect enabled.
	// The WithConnStateHandler option lets us monitor state transitions.
	c := conn.MustConnect(ctx,
		opcua.AutoReconnect(true),
		opcua.ReconnectInterval(*interval),
		opcua.WithConnStateHandler(func(state opcua.ConnState) {
			// This callback is told the state transitions, in order, on a
			// goroutine of the client; states that follow each other
			// quickly may be coalesced (the latest wins).
			// Use it for monitoring, alerting, or coordinating application behavior.
			switch state {
			case opcua.Connecting:
				log.Println("[STATE] Connecting...")
			case opcua.Connected:
				log.Println("[STATE] Connected — operations will succeed")
			case opcua.Disconnected:
				log.Println("[STATE] Disconnected — operations will fail until reconnected")
			case opcua.Reconnecting:
				log.Println("[STATE] Reconnecting...")
			case opcua.Closed:
				log.Println("[STATE] Closed — client shut down")
			}
		}),
	)
	defer func() {
		// ctx is done after an interrupt: Close gets its own time, so the
		// handler is told Closed before the program ends.
		closeCtx, cancelClose := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancelClose()
		_ = c.Close(closeCtx)
	}()

	id, err := ua.ParseNodeID(*nodeID)
	if err != nil {
		log.Fatalf("invalid node id: %v", err)
	}

	// Periodically read the node value. During a disconnection, reads will
	// return errors. Once the client reconnects, reads will succeed again.
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			dv, err := c.ReadValue(ctx, id)
			if err != nil {
				// During reconnection, reads return errors. This is expected.
				// The auto-reconnect logic handles recovery in the background.
				log.Printf("[READ] Error: %v (state: %s)", err, c.State())
				continue
			}
			if dv.Status != ua.StatusOK {
				log.Printf("[READ] Bad status: %s", dv.Status)
				continue
			}
			fmt.Printf("[READ] %s = %v\n", *nodeID, dv.Value.Value())
		}
	}
}
