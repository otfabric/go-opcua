// SPDX-License-Identifier: MIT

package pubsubstore_test

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/server/pubsubstore"
	"github.com/otfabric/go-opcua/ua"
)

// A configuration a server does not start with is corrected in its store, with the
// server stopped.
func Example_recovery() {
	ctx := context.Background()
	dir, err := os.MkdirTemp("", "pubsub-store")
	if err != nil {
		fmt.Println(err)
		return
	}
	defer func() { _ = os.RemoveAll(dir) }()
	st, err := pubsubstore.OpenDir(ctx, dir, pubsubstore.Options{Owner: "urn:example:server"})
	if err != nil {
		fmt.Println(err)
		return
	}
	defer func() { _ = st.Close() }()
	// The NamespaceArray of the server, as it was when it stored the configuration.
	namespaces := []string{"http://opcfoundation.org/UA/"}

	// The DataSetWriterId 1 in each WriterGroup.
	old := &ua.PubSubConfiguration2DataType{Enabled: true, Connections: []*ua.PubSubConnectionDataType{
		pubsub.AttachWriterGroups(pubsub.UDPConnection("line", "opc.udp://239.0.0.1:4840", uint16(7)),
			pubsub.WriterGroup("fast", 1, time.Second, pubsub.DataSetWriter("speed", 1, "")),
			pubsub.WriterGroup("slow", 2, time.Minute, pubsub.DataSetWriter("wear", 1, ""))),
	}}
	if err := st.StorePubSubConfiguration(ctx, old, namespaces); err != nil {
		fmt.Println(err)
		return
	}

	cfg, err := st.LoadPubSubConfiguration(ctx, namespaces)
	if err != nil {
		fmt.Println(err)
		return
	}
	valid := func() error {
		return pubsub.Validate(&ua.PubSubConfigurationDataType{PublishedDataSets: cfg.PublishedDataSets, Connections: cfg.Connections, Enabled: cfg.Enabled})
	}
	fmt.Println(valid())

	// Another DataSetWriterId is another layout: a GroupVersion of 0 has the server
	// give the WriterGroup a new one, as subscribers know the old one.
	slow := cfg.Connections[0].WriterGroups[1]
	slow.DataSetWriters[0].DataSetWriterID = 2
	if ms, ok := slow.MessageSettings.Value.(*ua.UADPWriterGroupMessageDataType); ok {
		ms.GroupVersion = 0
	}
	if err := valid(); err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println("stored:", st.StorePubSubConfiguration(ctx, cfg, namespaces))
	// Output:
	// pubsub: connection "line": writer group "slow": writer "wear": DataSetWriterId 1 is used by writer "speed" of writer group "fast" of connection "line": it is unique for the PublisherId UInt16 7
	// stored: <nil>
}
