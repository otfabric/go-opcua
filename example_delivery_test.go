// SPDX-License-Identifier: MIT

package opcua_test

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil/examplekit"
	"github.com/otfabric/go-opcua/ua"
)

// A consumer that may fall behind gets a delivery queue: the client never
// waits for it, and when 64 notifications wait, the oldest is dropped and
// counted for each new one.
func ExampleSubscriptionBuilder_DeliveryQueue() {
	plant := examplekit.New().Start()
	defer plant.Close()
	c, ctx := plant.Connect(), context.Background()

	sub, notifications, err := c.NewSubscription().
		Interval(20*time.Millisecond).
		DeliveryQueue(64, opcua.DeliveryDropOldest).
		Monitor(plant.ID("Temperature")).
		Start(ctx)
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = sub.Cancel(ctx) }()

read:
	for n := range notifications {
		if n.Error != nil {
			log.Fatal(n.Error)
		}
		changes, ok := n.Value.(*ua.DataChangeNotification)
		if !ok {
			continue
		}
		for _, item := range changes.MonitoredItems {
			value := item.Value.Value.Value().(float64)
			fmt.Println(value)
			if value > 22 {
				break read
			}
		}
		plant.Set("Temperature", 23.0)
	}
	st := sub.DeliveryStats()
	fmt.Println(st.Policy, st.QueueSize, st.Dropped)
	// Output:
	// 21.5
	// 23
	// DeliveryDropOldest 64 0
}
