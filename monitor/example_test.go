// SPDX-License-Identifier: MIT

package monitor_test

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil/examplekit"
	"github.com/otfabric/go-opcua/monitor"
)

// Values on a channel, by the string form of the NodeIds.
func ExampleNodeMonitor_ChanSubscribe() {
	plant := examplekit.New().Start()
	defer plant.Close()
	c, ctx := plant.Connect(), context.Background()

	m, err := monitor.NewNodeMonitor(c)
	if err != nil {
		log.Fatal(err)
	}
	m.SetErrorHandler(func(_ *opcua.Client, _ *monitor.Subscription, err error) { log.Print(err) })
	values := make(chan *monitor.DataChangeMessage, 16)
	sub, err := m.ChanSubscribe(ctx, &opcua.SubscriptionParameters{Interval: 20 * time.Millisecond}, values,
		plant.ID("Temperature").String())
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = sub.Unsubscribe(ctx) }()

	for v := range values {
		if v.Error != nil {
			log.Fatal(v.Error)
		}
		fmt.Println(v.Value.Value())
		if v.Value.Value() == 23.0 {
			return
		}
		plant.Set("Temperature", 23.0)
	}
	// Output:
	// 21.5
	// 23
}
