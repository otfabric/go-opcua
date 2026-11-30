// SPDX-License-Identifier: MIT

package opcua_test

import (
	"context"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil/examplekit"
)

// counters counts the service calls. The methods are called by the goroutine of
// the call, so they do not block.
type counters struct {
	mu       sync.Mutex
	requests map[string]int
}

func (c *counters) OnRequest(service string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.requests[service]++
}
func (c *counters) OnResponse(string, time.Duration)     {}
func (c *counters) OnError(string, time.Duration, error) {}
func (c *counters) OnTimeout(string, time.Duration)      {}

func (c *counters) count(service string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.requests[service]
}

// The service calls of a client, for a metrics system.
func ExampleWithMetrics() {
	plant := examplekit.New().Start()
	defer plant.Close()
	m := &counters{requests: map[string]int{}}
	c, ctx := plant.Connect(opcua.WithMetrics(m)), context.Background()

	before := m.count("Read") // Connect reads the NamespaceArray and the limits
	for range 3 {
		if _, err := c.ReadValue(ctx, plant.ID("Temperature")); err != nil {
			log.Fatal(err)
		}
	}
	if _, err := c.WriteNodeValue(ctx, plant.ID("Setpoint"), 55.0); err != nil {
		log.Fatal(err)
	}
	fmt.Println(m.count("Read")-before, m.count("Write"))
	// Output: 3 1
}
