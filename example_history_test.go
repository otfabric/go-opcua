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

// historyStart is the time of the first of the six values of temperatureHistory.
var historyStart = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

// temperatureHistory is a server with a history of the Temperature: 20 to 25 in
// steps of 10 seconds.
func temperatureHistory() (*examplekit.Plant, *server.Historian) {
	plant := examplekit.New()
	h := server.NewHistorian() // in memory; server.HistoryProvider is the interface of another store
	h.EnableNode(plant.ID("Temperature"), 1000)
	plant.Server.SetHistorian(h)
	access := ua.AccessLevelTypeCurrentRead | ua.AccessLevelTypeHistoryRead | ua.AccessLevelTypeHistoryWrite
	n := plant.NS.Node(plant.ID("Temperature"))
	for _, a := range []ua.AttributeID{ua.AttributeIDAccessLevel, ua.AttributeIDUserAccessLevel} {
		if err := n.SetAttribute(a, server.DataValueFromValue(byte(access))); err != nil {
			log.Fatal(err)
		}
	}
	for i := range 6 {
		at := historyStart.Add(time.Duration(i) * 10 * time.Second)
		h.RecordValue(plant.ID("Temperature"), &ua.DataValue{
			EncodingMask: ua.DataValueValue | ua.DataValueSourceTimestamp,
			Value:        ua.MustVariant(20 + float64(i)), SourceTimestamp: at,
		})
	}
	return plant, h
}

// The raw values of a time range; the iterator follows the continuation points.
func ExampleClient_ReadHistoryAll() {
	plant, _ := temperatureHistory()
	plant.Start()
	defer plant.Close()
	c, ctx := plant.Connect(), context.Background()

	for v, err := range c.ReadHistoryAll(ctx, plant.ID("Temperature"), historyStart, historyStart.Add(30*time.Second)) {
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(v.SourceTimestamp.Format(time.TimeOnly), v.Value.Value())
	}
	// Output:
	// 12:00:00 20
	// 12:00:10 21
	// 12:00:20 22
}

// The average of each half minute (OPC 10000-13).
func ExampleClient_HistoryReadProcessed() {
	plant, _ := temperatureHistory()
	plant.Start()
	defer plant.Close()
	c, ctx := plant.Connect(), context.Background()

	res, err := c.HistoryReadProcessed(ctx,
		[]*ua.HistoryReadValueID{{NodeID: plant.ID("Temperature")}},
		&ua.ReadProcessedDetails{
			StartTime:              historyStart,
			EndTime:                historyStart.Add(time.Minute),
			ProcessingInterval:     30_000, // ms
			AggregateType:          []*ua.NodeID{ua.NewNumericNodeID(0, id.AggregateFunctionAverage)},
			AggregateConfiguration: &ua.AggregateConfiguration{UseServerCapabilitiesDefaults: true},
		})
	if err != nil {
		log.Fatal(err)
	}
	if st := res.Results[0].StatusCode; st != ua.StatusOK {
		log.Fatal(st)
	}
	for _, v := range res.Results[0].HistoryData.Value.(*ua.HistoryData).DataValues {
		fmt.Println(v.SourceTimestamp.Format(time.TimeOnly), v.Value.Value())
	}
	// Output:
	// 12:00:00 21
	// 12:00:30 24
}

// An Annotation of a value of the history.
func ExampleClient_UpdateAnnotations() {
	plant, _ := temperatureHistory()
	if err := plant.Server.EnableAnnotations(plant.ID("Temperature")); err != nil {
		log.Fatal(err)
	}
	plant.Start()
	defer plant.Close()
	c, ctx := plant.Connect(), context.Background()

	status, err := c.UpdateAnnotations(ctx, plant.ID("Temperature"), ua.PerformUpdateTypeInsert, opcua.HistoryAnnotation{
		Time:       historyStart,
		Annotation: &ua.Annotation{Message: "burner replaced", UserName: "anna", AnnotationTime: historyStart.Add(time.Hour)},
	})
	if err != nil {
		log.Fatal(err)
	}
	if status[0] != ua.StatusGoodEntryInserted {
		log.Fatal(status[0])
	}
	annotations, err := c.ReadAnnotations(ctx, plant.ID("Temperature"), historyStart)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(annotations[0].Annotation.Message)
	// Output: burner replaced
}

// The events of an Object that the server keeps, and a client reads later (OPC
// 10000-11 §5.4).
func ExampleClient_ReadEventHistory() {
	plant := examplekit.New()
	h := server.NewHistorian() // in memory; server.EventHistoryProvider is the interface of another store
	h.EnableEvents(plant.ID("Boiler"), 1000)
	plant.Server.SetHistorian(h)
	if err := plant.Server.EnableEventHistory(plant.ID("Boiler"), server.EventHistoryOptions{}); err != nil {
		log.Fatal(err)
	}
	plant.Start()
	defer plant.Close()
	c, ctx := plant.Connect(), context.Background()

	for i, text := range []string{"burner on", "burner off"} {
		plant.Server.ReportEvent(&server.BaseEvent{
			SourceNode: plant.ID("Boiler"), SourceName: "Boiler", Severity: 300,
			Time: historyStart.Add(time.Duration(i) * time.Minute), Message: ua.NewLocalizedText(text),
		})
	}

	// The server stores an event after ReportEvent has returned.
	filter := ua.NewEventFilter().Select("Time", "Message").Build()
	var events []*ua.HistoryEventFieldList
	for len(events) < 2 {
		var err error
		if events, err = c.ReadEventHistory(ctx, plant.ID("Boiler"), historyStart, historyStart.Add(time.Hour), filter, 0); err != nil {
			log.Fatal(err)
		}
	}
	for _, e := range events {
		fmt.Println(e.EventFields[0].Value().(time.Time).Format(time.TimeOnly), e.EventFields[1].Value().(*ua.LocalizedText).Text)
	}
	// Output:
	// 12:00:00 burner on
	// 12:01:00 burner off
}
