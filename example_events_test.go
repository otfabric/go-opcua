// SPDX-License-Identifier: MIT

package opcua_test

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/examplekit"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// Events of the Boiler with a Severity of at least 500.
func ExampleSubscriptionBuilder_MonitorEvents() {
	plant := examplekit.New()
	// The Boiler becomes a notifier of events.
	if err := plant.Boiler.SetAttribute(ua.AttributeIDEventNotifier, server.DataValueFromValue(byte(ua.EventNotifierTypeSubscribeToEvents))); err != nil {
		log.Fatal(err)
	}
	plant.Start()
	defer plant.Close()
	c, ctx := plant.Connect(), context.Background()

	filter := ua.NewEventFilter().
		Select("Message", "Severity").
		Where(ua.Field("Severity").GreaterThanOrEqual(uint16(500))).
		Build()
	sub, notifications, err := c.NewSubscription().
		Interval(20*time.Millisecond).
		MonitorEvents(filter, plant.ID("Boiler")).
		Start(ctx)
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = sub.Cancel(ctx) }()

	for message, severity := range map[string]uint16{"filter is dirty": 100, "overheating": 900} {
		if err := plant.Server.EmitBaseEvent(plant.ID("Boiler"), &server.BaseEvent{
			SourceNode: plant.ID("Boiler"),
			SourceName: "Boiler",
			Message:    ua.NewLocalizedText(message),
			Severity:   severity,
		}); err != nil {
			log.Fatal(err)
		}
	}
	for n := range notifications {
		if n.Error != nil {
			log.Fatal(n.Error)
		}
		if events, ok := n.Value.(*ua.EventNotificationList); ok {
			for _, ev := range events.Events {
				fmt.Println(ev.EventFields[0].Value().(*ua.LocalizedText).Text, ev.EventFields[1].Value())
			}
			return
		}
	}
	// Output: overheating 900
}

// A limit alarm of the Temperature, which an operator acknowledges.
func ExampleClient_Acknowledge() {
	plant := examplekit.New()
	high := 80.0
	alarm, err := plant.Server.AddCondition(server.ConditionConfig{
		Type:     ua.NewNumericNodeID(0, id.ExclusiveLevelAlarmType),
		Name:     "Overheating",
		Source:   plant.ID("Boiler"),
		Severity: 800,
		Limits:   server.AlarmLimits{High: &high},
	})
	if err != nil {
		log.Fatal(err)
	}
	plant.Start()
	defer plant.Close()
	c, ctx := plant.Connect(), context.Background()

	sub, notifications, err := c.NewSubscription().
		Interval(20*time.Millisecond).
		MonitorEvents(opcua.NewConditionEventFilter(), ua.NewNumericNodeID(0, id.Server)).
		Start(ctx)
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = sub.Cancel(ctx) }()

	if err := alarm.EvaluateLimits(95); err != nil { // the application has a new value
		log.Fatal(err)
	}
	for n := range notifications {
		if n.Error != nil {
			log.Fatal(n.Error)
		}
		events, ok := n.Value.(*ua.EventNotificationList)
		if !ok {
			continue
		}
		for _, e := range events.Events {
			ev, err := opcua.ParseConditionEvent(e)
			if err != nil {
				log.Fatal(err)
			}
			fmt.Printf("%s: active %t, acknowledged %t\n", ev.ConditionName, *ev.Active, *ev.Acked)
			if *ev.Acked {
				return
			}
			if err := c.Acknowledge(ctx, ev.ConditionID, ev.EventID, "on my way"); err != nil {
				log.Fatal(err)
			}
		}
	}
	// Output:
	// Overheating: active true, acknowledged false
	// Overheating: active true, acknowledged true
}
