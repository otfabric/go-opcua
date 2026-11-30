// SPDX-License-Identifier: MIT

package pubsub_test

import (
	"context"
	"crypto/rand"
	"fmt"
	"log"
	"net"
	"time"

	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/ua"
)

// A publisher and a subscriber with signed and encrypted UADP messages over UDP.
// Both have the keys here; a Security Key Service gives them to the applications
// of a plant and changes them (package sks).
func ExampleSecure() {
	const group = "plant" // the SecurityGroup
	policy := security.Aes256CTR()
	key, err := security.GenerateKey(policy, rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	ring := func() *security.KeyRing {
		r := security.NewKeyRing(group, policy)
		if err := r.SetKeys(policy.URI(), 1, [][]byte{key}, time.Hour, time.Hour); err != nil {
			log.Fatal(err)
		}
		return r
	}
	url := "opc.udp://" + freeAddress()

	temperature := ua.NewStringNodeID(1, "Temperature")
	values := pubsub.NewMemoryDataSource()
	if err := values.Set(temperature, 21.5); err != nil {
		log.Fatal(err)
	}
	dataSet := pubsub.PublishedDataItems("Boiler", pubsub.Var("Temperature", temperature, ua.TypeIDDouble))
	writers := pubsub.Secure(
		pubsub.WriterGroup("writers", 1, 20*time.Millisecond, pubsub.DataSetWriter("boiler", 1, "Boiler")),
		ua.MessageSecurityModeSignAndEncrypt, group)
	publisher, err := pubsub.New(
		pubsub.NewConfiguration([]*ua.PublishedDataSetDataType{dataSet},
			pubsub.AttachWriterGroups(pubsub.UDPConnection("line", url, uint16(7)), writers)),
		pubsub.WithDataSource(values), pubsub.WithKeySource(group, ring()))
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = publisher.Close() }()

	received := make(chan *pubsub.ReceivedDataSet, 64)
	readers := pubsub.Secure(
		pubsub.ReaderGroup("readers", pubsub.DataSetReader("boiler", uint16(7), 1, 1, pubsub.DataSetMetaDataOf(dataSet))),
		ua.MessageSecurityModeSignAndEncrypt, group)
	subscriber, err := pubsub.New(
		pubsub.NewConfiguration(nil, pubsub.AttachReaderGroups(pubsub.UDPConnection("line", url, nil), readers)),
		pubsub.WithKeySource(group, ring()),
		pubsub.WithDataSetHandler(func(ds *pubsub.ReceivedDataSet) {
			select {
			case received <- ds:
			default: // do not block the runtime
			}
		}))
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = subscriber.Close() }()

	ctx := context.Background()
	for _, rt := range []*pubsub.PubSub{subscriber, publisher} {
		if err := rt.Start(ctx); err != nil {
			log.Fatal(err)
		}
	}
	ds := <-received
	fmt.Println(ds.Fields[0].Name, ds.Fields[0].Value.Value.Value())
	// Output: Temperature 21.5
}

// freeAddress is a unicast address on this machine; a multicast group such as
// 239.0.0.1:4840 reaches many subscribers.
func freeAddress() string {
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	return c.LocalAddr().String()
}

// A publisher to an MQTT broker over TLS with JSON messages. The user name and
// password of the broker are given with WithTransportConfig.
func ExampleMQTTConnection() {
	temperature := ua.NewStringNodeID(1, "Temperature")
	dataSet := pubsub.PublishedDataItems("Boiler", pubsub.Var("Temperature", temperature, ua.TypeIDDouble))
	group := pubsub.JSONWriterGroup("writers", 1, time.Second, "plant/boiler",
		pubsub.DataSetWriter("boiler", 1, "Boiler"))
	cfg := pubsub.NewConfiguration([]*ua.PublishedDataSetDataType{dataSet},
		pubsub.AttachWriterGroups(
			pubsub.MQTTConnection("broker", "mqtts://broker.example:8883", "boiler-1", pubsub.MappingJSON), group))

	fmt.Println(pubsub.Validate(cfg))
	// Output: <nil>
}
