// SPDX-License-Identifier: MIT

package pubsub

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/pubsub/transport"
	"github.com/otfabric/go-opcua/pubsub/uadp"
	"github.com/otfabric/go-opcua/ua"
)

func addressReader(name, url string, md *ua.DataSetMetaDataType) *ua.DataSetReaderDataType {
	r := DataSetReader(name, uint16(5), 7, 1, md)
	r.TransportSettings = ua.NewExtensionObject(&ua.DatagramDataSetReaderTransportDataType{
		Address: ua.NewExtensionObject(&ua.NetworkAddressURLDataType{URL: url}),
	})
	return r
}

func readerID(t *testing.T, p *PubSub, name string) ComponentID {
	t.Helper()
	return mustID(t, p, KindDataSetReader, mustID(t, p, KindReaderGroup, mustID(t, p, KindConnection, Root, "sub"), "rg"), name)
}

func received(t *testing.T, p *PubSub, id ComponentID) uint64 {
	t.Helper()
	st, err := p.Status(id)
	require.NoError(t, err)
	return st.Counters.DataSetMessagesReceived
}

// The Address of a DataSetReader "overwrites the Address on the
// PubSubConnection" (Part 14 §6.4.1.6.1).
func TestReaderAddress(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	other := url + "-other"
	md := MetaData("pds", Field{Name: "a", Type: ua.TypeIDInt32})
	noMD := addressReader("same", other, nil)
	p := newRuntime(t, NewConfiguration(nil, AttachReaderGroups(memConnection("sub", url, nil),
		ReaderGroup("rg", DataSetReader("own", uint16(5), 7, 1, md), addressReader("other", other, md), noMD))),
		WithRetryInterval(5*time.Millisecond), WithChunkReassembly(uadp.ReassemblerOptions{Timeout: 50 * time.Millisecond}))
	own, oth, same := readerID(t, p, "own"), readerID(t, p, "other"), readerID(t, p, "same")
	require.Eventually(t, func() bool { return bus.subscribers(url) == 1 && bus.subscribers(other) == 1 }, 5*time.Second, time.Millisecond)
	nm := func(value int32) []byte {
		b, err := uadp.Encode(&message.NetworkMessage{
			Type: message.NetworkMessageDataSet, UADPMask: DefaultUADPNetworkMessageContentMask,
			PublisherID: message.NewPublisherID(message.PublisherIDUInt16, 5),
			GroupHeader: message.GroupHeader{WriterGroupID: 7},
			Messages: []*message.DataSetMessage{{DataSetWriterID: 1, Valid: true, Fields: []*message.Field{{
				Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(value)},
			}}}},
		}, nil)
		require.NoError(t, err)
		return b
	}
	bus.inject(url, "", nm(1))
	waitState(t, p, own, ua.PubSubStateOperational)
	bus.inject(other, "", nm(2))
	waitState(t, p, oth, ua.PubSubStateOperational)
	waitState(t, p, same, ua.PubSubStateOperational)
	require.Equal(t, []uint64{1, 1, 1}, []uint64{received(t, p, own), received(t, p, oth), received(t, p, same)})

	// Probes and Actions are for the address of a connection.
	before := counters(t, p)
	probe, err := uadp.Encode(&message.NetworkMessage{Type: message.NetworkMessageDiscoveryRequest,
		Request: &message.DiscoveryRequest{ProbeType: message.ProbePublisherInformation, InformationType: message.InformationDataSetMetaData}}, nil)
	require.NoError(t, err)
	bus.inject(other, "", probe)
	action := `"MessageType":"ua-action-request","PublisherId":"5","Messages":[{"DataSetWriterId":1,"ActionTargetId":1,"RequestId":1,"ActionState":0,"Payload":{"a":{"Type":6,"Body":5}}}]}`
	bus.inject(other, "", []byte(`{"MessageId":"x",`+action))
	bus.inject(other, "", []byte(`{"MessageId":"y","Pad":"`+strings.Repeat("p", 600)+`",`+action))
	require.Eventually(t, func() bool { return bus.settled(other) }, 5*time.Second, time.Millisecond)
	require.Equal(t, before.NetworkMessagesReceived+1, counters(t, p).NetworkMessagesReceived)
	require.Equal(t, before.DataSetMessagesReceived, counters(t, p).DataSetMessagesReceived)

	// Announcements on the address of the connection are for every reader, and
	// those on the one of the readers too.
	for i, at := range []string{url, other} {
		announcement, err := uadp.Encode(&message.NetworkMessage{
			Type: message.NetworkMessageDiscoveryResponse, UADPMask: ua.UADPNetworkMessageContentMaskPublisherID,
			PublisherID: message.NewPublisherID(message.PublisherIDUInt16, 5),
			Discovery: &message.Discovery{Type: message.DiscoveryDataSetMetaData, DataSetWriterID: 1,
				MetaData: &ua.DataSetMetaDataType{Name: "pds", Fields: md.Fields, ConfigurationVersion: &ua.ConfigurationVersionDataType{MajorVersion: uint32(i + 1)}}},
		}, nil)
		require.NoError(t, err)
		bus.inject(at, "", announcement)
		require.Eventually(t, func() bool {
			cfg, err := p.DataSetReaderConfig(same)
			return err == nil && cfg.DataSetMetaData != nil && cfg.DataSetMetaData.ConfigurationVersion != nil && cfg.DataSetMetaData.ConfigurationVersion.MajorVersion == uint32(i+1)
		}, 5*time.Second, time.Millisecond)
	}

	// Chunks that are not completed.
	chunk, err := uadp.Encode(&message.NetworkMessage{
		Type: message.NetworkMessageDataSet, UADPMask: DefaultUADPNetworkMessageContentMask,
		PublisherID: message.NewPublisherID(message.PublisherIDUInt16, 5),
		GroupHeader: message.GroupHeader{WriterGroupID: 7},
		Messages:    []*message.DataSetMessage{{DataSetWriterID: 1}},
		Chunk:       &message.Chunk{MessageSequenceNumber: 1, TotalSize: 2000, Data: make([]byte, 1000)},
	}, nil)
	require.NoError(t, err)
	bus.inject(other, "", chunk)
	require.Eventually(t, func() bool {
		c := counters(t, p)
		return c.ChunksReceived == 1 && c.ChunksDiscarded == 1
	}, 5*time.Second, time.Millisecond)

	// The address is open as long as a reader of it is enabled.
	require.NoError(t, p.Disable(oth))
	require.Equal(t, 1, bus.subscribers(other))
	require.NoError(t, p.Disable(same))
	require.Eventually(t, func() bool { return bus.subscribers(other) == 0 }, 5*time.Second, time.Millisecond)
	require.NoError(t, p.Enable(oth))
	require.Eventually(t, func() bool { return bus.subscribers(other) == 1 }, 5*time.Second, time.Millisecond)
	conn := mustID(t, p, KindConnection, Root, "sub")
	require.NoError(t, p.Disable(conn))
	require.Eventually(t, func() bool { return bus.subscribers(other) == 0 }, 5*time.Second, time.Millisecond)
	require.NoError(t, p.Enable(conn))
	require.Eventually(t, func() bool { return bus.subscribers(other) == 1 }, 5*time.Second, time.Millisecond)
	bus.inject(other, "", nm(3))
	waitState(t, p, oth, ua.PubSubStateOperational)
}

// An Address that cannot be opened is the Error of its readers, and tried again.
func TestReaderAddressRetry(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	other := url + "-other"
	cfg := func() *ua.PubSubConfigurationDataType {
		return NewConfiguration(nil, AttachReaderGroups(memConnection("sub", url, nil), ReaderGroup("rg", addressReader("r", other, nil))))
	}
	bus.mu.Lock()
	bus.failOpen[other], bus.failSub[other] = 3, true
	bus.mu.Unlock()
	p := start(t, cfg())
	waitState(t, p, readerID(t, p, "r"), ua.PubSubStateError)
	require.Eventually(t, func() bool {
		bus.mu.Lock()
		defer bus.mu.Unlock()
		return bus.opened[other] > 0
	}, 5*time.Second, time.Millisecond)
	bus.mu.Lock()
	delete(bus.failSub, other)
	bus.mu.Unlock()
	waitState(t, p, readerID(t, p, "r"), ua.PubSubStatePreOperational)
	require.NoError(t, p.Close())

	// Closed while it waits for the next attempt.
	bus.mu.Lock()
	bus.failOpen[other] = 1
	bus.mu.Unlock()
	p = newRuntime(t, cfg(), WithRetryInterval(time.Hour))
	waitState(t, p, readerID(t, p, "r"), ua.PubSubStateError)
	require.NoError(t, p.Disable(readerID(t, p, "r")))
	waitState(t, p, readerID(t, p, "r"), ua.PubSubStateDisabled)
	require.NoError(t, p.Close())

	// Disabled while it opens.
	hold := make(chan struct{})
	bus.mu.Lock()
	bus.holdOpen[other] = hold
	bus.mu.Unlock()
	p = newRuntime(t, cfg())
	require.Eventually(t, func() bool {
		bus.mu.Lock()
		defer bus.mu.Unlock()
		return bus.held[other] == 1
	}, 5*time.Second, time.Millisecond)
	require.NoError(t, p.Disable(readerID(t, p, "r")))
	close(hold)
	require.NoError(t, p.Close())
	require.Zero(t, bus.subscribers(other))

	// A hook that fails.
	p = newRuntime(t, cfg(), WithTransportConfig(func(_ *ua.PubSubConnectionDataType, c *transport.Config) {
		if c.URL == other {
			panic("hook")
		}
	}))
	waitState(t, p, readerID(t, p, "r"), ua.PubSubStateError)
}

// The Address of a reader over UDP unicast: another port of the host.
func TestReaderAddressUDP(t *testing.T) {
	t.Parallel()
	ds, pds := e2eData(t)
	port := freeUDPPort(t)
	g := WriterGroup("wg", 7, 20*time.Millisecond, DataSetWriter("w", 1, "pds"))
	g.TransportSettings = groupAddress(fmt.Sprintf("opc.udp://127.0.0.1:%d", port))
	got := &recorder{}
	newRuntime(t, NewConfiguration(nil,
		AttachReaderGroups(UDPConnection("sub", fmt.Sprintf("opc.udp://localhost:%d", freeUDPPort(t)), nil),
			ReaderGroup("rg", addressReader("r", fmt.Sprintf("opc.udp://localhost:%d", port), pds.DataSetMetaData)))),
		WithDataSetHandler(got.handler))
	newRuntime(t, NewConfiguration([]*ua.PublishedDataSetDataType{pds},
		AttachWriterGroups(UDPConnection("pub", fmt.Sprintf("opc.udp://localhost:%d", freeUDPPort(t)), uint16(5)), g)), WithDataSource(ds))
	require.Eventually(t, func() bool { return len(got.dataSets()) > 0 }, 10*time.Second, 5*time.Millisecond)
}

// The Address of a reader is one of the transport of its connection and of no
// other connection (Part 14 §7.3.2.1 to §7.3.2.3).
func TestReaderAddressConfig(t *testing.T) {
	t.Parallel()
	const path = `connection "sub": reader group "rg": reader "r": TransportSettings.Address`
	conn := func(url string) *ua.PubSubConnectionDataType {
		return AttachReaderGroups(UDPConnection("sub", "opc.udp://239.0.0.1:4840", nil), ReaderGroup("rg", addressReader("r", url, nil)))
	}
	for url, msg := range map[string]string{
		"opc.eth://01-00-5E-00-00-01": "a opc.eth URL on a opc.udp connection",
		"239.0.0.2":                   "",
		"opc.udp://224.0.2.14:4840":   "224.0.2.14 is only for discovery",
	} {
		for what, err := range map[string]error{"Validate": Validate(NewConfiguration(nil, conn(url))), "New": newErr(NewConfiguration(nil, conn(url)))} {
			var ce *ConfigError
			require.ErrorAs(t, err, &ce, what)
			require.Equal(t, path, ce.Path, what)
			require.ErrorContains(t, err, msg, what)
		}
	}

	// That of the connection itself is none, with the reader of both.
	p, err := New(NewConfiguration(nil, conn("opc.udp://239.0.0.1")))
	require.NoError(t, err)
	require.Zero(t, p.conns[0].rgs[0].readers[0].at)
	p, err = New(NewConfiguration(nil, conn("opc.udp://239.0.0.2")))
	require.NoError(t, err)
	require.Equal(t, receiveAddress{url: "opc.udp://239.0.0.2"}, p.conns[0].rgs[0].readers[0].at)
	require.NoError(t, Validate(NewConfiguration(nil, conn("opc.udp://239.0.0.2"), UDPConnection("c", "opc.udp://239.0.0.3", nil))))

	second := UDPConnection("c", "opc.udp://239.0.0.2:4840", nil)
	require.ErrorContains(t, Validate(NewConfiguration(nil, conn("opc.udp://239.0.0.2"), second)), `connection "c": Address: is that of connection "sub"`)
	require.ErrorContains(t, Validate(NewConfiguration(nil, second, conn("opc.udp://239.0.0.2"))), `connection "sub": Address of a DataSetReader: is that of connection "c"`)
	_, err = p.AddConnection(second)
	require.ErrorContains(t, err, `connection "c": Address: is that of connection "sub"`)
	second.Address = ua.NewExtensionObject(&ua.NetworkAddressURLDataType{URL: "opc.udp://239.0.0.4"})
	_, err = p.AddConnection(second)
	require.NoError(t, err)
	_, err = p.AddDataSetReader(p.conns[0].rgs[0].id, addressReader("r2", "opc.udp://239.0.0.4", nil))
	require.ErrorContains(t, err, `reader "r2": TransportSettings.Address: is that of connection "c"`)
	_, err = p.AddDataSetReader(p.conns[0].rgs[0].id, addressReader("r2", "opc.udp://239.0.0.2", nil))
	require.NoError(t, err)
	_, err = p.AddDataSetReader(p.conns[0].rgs[0].id, addressReader("r3", "opc.eth://01-00-5E-00-00-01", nil))
	require.Error(t, err)
}
