// SPDX-License-Identifier: MIT

package pubsub_test

import (
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/ua"
)

// check tells what is wrong with a configuration, without a server, a connection or
// a change of it. Validate does not know the default PublisherId, which New does;
// New opens no connection before Start.
func check(cfg *ua.PubSubConfigurationDataType, defaultPublisherID uint64) error {
	if err := pubsub.Validate(cfg); err != nil {
		return err
	}
	ps, err := pubsub.New(cfg, pubsub.WithDefaultPublisherID(defaultPublisherID))
	if err != nil {
		return err
	}
	return ps.Close()
}

// readFile returns the configuration of a UABinaryFile (Part 14 §9.1.3.7.1), as it is
// read from the PubSubConfiguration Object of a server.
func readFile(name string) (*ua.PubSubConfigurationDataType, error) {
	b, err := os.ReadFile(name)
	if err != nil {
		return nil, err
	}
	var f ua.UABinaryFileDataType
	if _, err := ua.Decode(b, &f); err != nil {
		return nil, err
	}
	if f.Body == nil {
		return nil, errors.New("no body")
	}
	eo, ok := f.Body.Value().(*ua.ExtensionObject)
	if !ok || eo == nil {
		return nil, errors.New("the body is not a Structure")
	}
	cfg, ok := eo.Value.(*ua.PubSubConfiguration2DataType)
	if !ok || cfg == nil {
		return nil, errors.New("the body is not a PubSubConfiguration2DataType")
	}
	return &ua.PubSubConfigurationDataType{PublishedDataSets: cfg.PublishedDataSets, Connections: cfg.Connections, Enabled: cfg.Enabled}, nil
}

// A configuration in Go is checked before an upgrade: each error names one
// component, so it is corrected and checked again until there is none.
func ExampleValidate() {
	cfg := pubsub.NewConfiguration(nil,
		pubsub.AttachWriterGroups(pubsub.UDPConnection("line 1", "opc.udp://239.0.0.1:4840", uint16(7)),
			pubsub.WriterGroup("fast", 1, time.Second, pubsub.DataSetWriter("speed", 1, ""))),
		pubsub.AttachWriterGroups(pubsub.UDPConnection("line 2", "opc.udp://239.0.0.1:4841", uint16(0)),
			pubsub.WriterGroup("fast", 1, time.Second, pubsub.DataSetWriter("speed", 1, ""))))

	err := check(cfg, 77)
	fmt.Println(err)

	// The same PublisherId: the ids are in conflict then.
	cfg.Connections[1].PublisherID = ua.MustVariant(uint16(7))
	err = check(cfg, 77)
	var ce *pubsub.ConfigError
	if errors.As(err, &ce) {
		fmt.Println(ce.Path)
		fmt.Println(ce.Msg)
	}

	// Another one: each PublisherId has ids of its own.
	cfg.Connections[1].PublisherID = ua.MustVariant(uint16(8))
	fmt.Println(check(cfg, 77))
	// Output:
	// pubsub: connection "line 2": PublisherId UInt16 0 is invalid, a zero UInteger or an empty String: configure another one, or none for the default PublisherId
	// connection "line 2": writer group "fast"
	// WriterGroupId 1 is used by writer group "fast" of connection "line 1": it is unique for the PublisherId UInt16 7
	// <nil>
}

// A PubSubConfiguration file is checked before an upgrade. The file is not changed.
func ExampleValidate_file() {
	// The file of a server: two connections with the default PublisherId.
	cfg := &ua.PubSubConfiguration2DataType{Enabled: true}
	for i, port := range []uint16{4840, 4841} {
		cfg.Connections = append(cfg.Connections, pubsub.AttachWriterGroups(
			pubsub.UDPConnection(fmt.Sprintf("line %d", i+1), fmt.Sprintf("opc.udp://239.0.0.1:%d", port), nil),
			pubsub.WriterGroup("fast", uint16(i+1), time.Second, pubsub.DataSetWriter("speed", 1, ""))))
	}
	b, err := ua.Encode(&ua.UABinaryFileDataType{Body: ua.MustVariant(ua.NewExtensionObject(cfg))})
	if err != nil {
		fmt.Println(err)
		return
	}
	dir, err := os.MkdirTemp("", "pubsub")
	if err != nil {
		fmt.Println(err)
		return
	}
	defer func() { _ = os.RemoveAll(dir) }()
	name := dir + "/pubsub.bin"
	if err := os.WriteFile(name, b, 0o600); err != nil {
		fmt.Println(err)
		return
	}

	read, err := readFile(name)
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(check(read, 77))
	read.Connections[1].WriterGroups[0].DataSetWriters[0].DataSetWriterID = 2
	fmt.Println(check(read, 77))
	// Output:
	// pubsub: connection "line 2": writer group "fast": writer "speed": DataSetWriterId 1 is used by writer "speed" of writer group "fast" of connection "line 1": it is unique for the default PublisherId
	// <nil>
}
