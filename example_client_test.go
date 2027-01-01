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

func ExampleClient_ReadValues() {
	plant := examplekit.New().Start()
	defer plant.Close()
	c, ctx := plant.Connect(), context.Background()

	values, err := c.ReadValues(ctx, plant.ID("Temperature"), plant.ID("Running"), plant.ID("Unknown"))
	if err != nil {
		log.Fatal(err)
	}
	for _, v := range values {
		if v.Status != ua.StatusOK { // each node has a result of its own
			fmt.Println(v.Status == ua.StatusBadNodeIDUnknown)
			continue
		}
		fmt.Println(v.Value.Value())
	}
	// Output:
	// 21.5
	// true
	// true
}

func ExampleClient_WriteNodeValue() {
	plant := examplekit.New().Start()
	defer plant.Close()
	c, ctx := plant.Connect(), context.Background()

	status, err := c.WriteNodeValue(ctx, plant.ID("Setpoint"), 65.0)
	if err != nil { // the service failed
		log.Fatal(err)
	}
	fmt.Println(status == ua.StatusOK) // the result of the node

	// The server checks the type: the Variable is a Double.
	status, err = c.WriteNodeValue(ctx, plant.ID("Setpoint"), "hot")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(status == ua.StatusBadTypeMismatch)
	// Output:
	// true
	// true
}

// The nodes below an Object, as far down as they go; WalkLimit has a limit.
func ExampleNode_Walk() {
	plant := examplekit.New().Start()
	defer plant.Close()
	c, ctx := plant.Connect(), context.Background()

	for node, err := range c.Node(plant.ID("Boiler")).Walk(ctx) {
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(node.Ref.BrowseName.Name, node.Ref.NodeClass)
	}
	// Output:
	// Temperature NodeClassVariable
	// Setpoint NodeClassVariable
	// Running NodeClassVariable
}

// A path of BrowseNames in place of a NodeId.
func ExampleClient_NodeFromPath() {
	plant := examplekit.New().Start()
	defer plant.Close()
	c, ctx := plant.Connect(), context.Background()

	node, err := c.NodeFromPath(ctx, "Server.ServerStatus.State")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(node.ID)
	// Output: i=2259
}

// A Method of the server, with the arguments that clients can read.
func ExampleClient_CallMethod() {
	plant := examplekit.New()
	method := server.NewFolderNode(plant.ID("Boost"), "Boost")
	method.SetNodeClass(ua.NodeClassMethod)
	plant.NS.AddNode(method)
	plant.Boiler.AddRef(method, id.HasComponent, true)
	double := ua.NewNumericNodeID(0, id.Double)
	if err := method.SetMethodArguments(
		[]*ua.Argument{{Name: "Degrees", DataType: double, ValueRank: -1}},
		[]*ua.Argument{{Name: "Setpoint", DataType: double, ValueRank: -1}},
	); err != nil {
		log.Fatal(err)
	}
	plant.Server.RegisterMethod(plant.ID("Boiler"), plant.ID("Boost"),
		func(ctx context.Context, _, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
			// The server has checked the number and the types of the arguments.
			setpoint := 60 + args[0].Value().(float64)
			return []*ua.Variant{ua.MustVariant(setpoint)}, ua.StatusOK
		})
	plant.Start()
	defer plant.Close()
	c, ctx := plant.Connect(), context.Background()

	res, err := c.CallMethod(ctx, plant.ID("Boiler"), plant.ID("Boost"), 5.0)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(res.StatusCode == ua.StatusOK, res.OutputArguments[0].Value())

	res, err = c.CallMethod(ctx, plant.ID("Boiler"), plant.ID("Boost"), "five")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(res.StatusCode == ua.StatusBadInvalidArgument, res.InputArgumentResults[0] == ua.StatusBadTypeMismatch)
	// Output:
	// true 65
	// true true
}

// Data changes of a Variable, with a deadband: changes of less than 0.5 are not
// reported.
func ExampleClient_NewSubscription() {
	plant := examplekit.New().Start()
	defer plant.Close()
	c, ctx := plant.Connect(), context.Background()

	sub, notifications, err := c.NewSubscription().
		Interval(20*time.Millisecond).
		DataChangeFilter(ua.DataChangeTriggerStatusValue, ua.DeadbandTypeAbsolute, 0.5).
		Monitor(plant.ID("Temperature")).
		Start(ctx)
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = sub.Cancel(ctx) }()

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
				return
			}
		}
		plant.Set("Temperature", 21.6)
		plant.Set("Temperature", 23.0)
	}
	// Output:
	// 21.5
	// 23
}

// The values of some nodes, with a Subscription, or with Read from a server
// without Subscriptions. The loop ends with the context or a break.
func ExampleClient_WatchValues() {
	plant := examplekit.New().Start()
	defer plant.Close()
	c, ctx := plant.Connect(), context.Background()

	nodes := []*ua.NodeID{plant.ID("Temperature")}
	for change, err := range c.WatchValues(ctx, 20*time.Millisecond, nodes...) {
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(change.Value.Value.Value())
		if change.Value.Value.Value() == 23.0 {
			break
		}
		plant.Set("Temperature", 23.0)
	}
	// Output:
	// 21.5
	// 23
}

// A client that reconnects on its own, as it does by default, says so.
func ExampleAutoReconnect() {
	plant := examplekit.New().Start()
	defer plant.Close()
	ctx := context.Background()

	states := make(chan opcua.ConnState, 16)
	c, err := opcua.NewClient(plant.URL(), plant.Options(
		opcua.AutoReconnect(true), // the default
		opcua.ReconnectInterval(time.Second),
		opcua.SessionKeepAlive(10*time.Second), // finds a dead server while nothing is sent
		opcua.WithConnStateChan(states),
		opcua.WithSubscriptionRecoveryHandler(func(ev opcua.SubscriptionRecoveryEvent) {
			log.Printf("subscription %d: %s", ev.SubscriptionID, ev.Detail)
		}),
		opcua.WithRetryPolicy(opcua.ExponentialBackoff(100*time.Millisecond, 5*time.Second, 5)),
	)...)
	if err != nil {
		log.Fatal(err)
	}
	if err := c.Connect(ctx); err != nil {
		log.Fatal(err)
	}
	fmt.Println(<-states)
	fmt.Println(<-states)
	if err := c.Close(ctx); err != nil {
		log.Fatal(err)
	}
	// Output:
	// Connecting
	// Connected
}

// The values of all nodes of a type, wherever they are (OPC 10000-4 §5.10.3).
// Few servers support the Query service, and one of this library only with
// WithQuery: the others answer Bad_ServiceUnsupported, and Walk is what remains.
func ExampleClient_QueryFirst() {
	plant := examplekit.New(server.WithQuery(true)).Start()
	defer plant.Close()
	c, ctx := plant.Connect(), context.Background()

	res, err := c.QueryFirst(ctx, &ua.QueryFirstRequest{
		NodeTypes: []*ua.NodeTypeDescription{{
			TypeDefinitionNode: ua.NewExpandedNodeID(ua.NewNumericNodeID(0, id.BaseDataVariableType), "", 0),
			DataToReturn:       []*ua.QueryDataDescription{{AttributeID: ua.AttributeIDValue}},
		}},
	})
	if err != nil {
		log.Fatal(err)
	}
	sets, more := res.QueryDataSets, res.ContinuationPoint
	for len(more) > 0 {
		next, err := c.QueryNext(ctx, &ua.QueryNextRequest{ContinuationPoint: more})
		if err != nil {
			log.Fatal(err)
		}
		sets, more = append(sets, next.QueryDataSets...), next.RevisedContinuationPoint
	}
	for _, s := range sets {
		if s.NodeID.NodeID.Namespace() == plant.NS.ID() { // the server has some of its own
			fmt.Println(s.NodeID.NodeID, s.Values[0].Value())
		}
	}
	// Unordered output:
	// ns=1;s=Temperature 21.5
	// ns=1;s=Setpoint 60
	// ns=1;s=Running true
}
