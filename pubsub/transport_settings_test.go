// SPDX-License-Identifier: MIT

package pubsub

import (
	"encoding/binary"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/extobj"
	"github.com/otfabric/go-opcua/ua"
)

// vendorTransportSettings is a vendor TransportSettings that is registered,
// so that it decodes, and that the runtime does not execute.
type vendorTransportSettings struct{ Channel uint32 }

var vendorTransportID = ua.NewNumericNodeID(63, 9001)

func init() { ua.RegisterExtensionObject(vendorTransportID, new(vendorTransportSettings)) }

// eoBytes is the binary encoding of an ExtensionObject (Part 6 §5.2.2.15):
// the TypeId, the encoding and, unless length is -2, the length and the body.
func eoBytes(t testing.TB, id *ua.NodeID, encoding byte, length int32, body ...byte) []byte {
	t.Helper()
	b, err := ua.Encode(&ua.ExpandedNodeID{NodeID: id})
	require.NoError(t, err)
	b = append(b, encoding)
	if length != -2 {
		b = binary.LittleEndian.AppendUint32(b, uint32(length))
	}
	return append(b, body...)
}

// fromWire decodes the bytes b of an ExtensionObject.
func fromWire(t testing.TB, b []byte) *ua.ExtensionObject {
	t.Helper()
	eo := new(ua.ExtensionObject)
	n, err := ua.Decode(b, eo)
	require.NoError(t, err)
	require.Equal(t, len(b), n)
	return eo
}

// refusedOnWire is what no component accepts as TransportSettings, as bytes
// on the wire, with the reason.
func refusedOnWire(t testing.TB) map[string]struct {
	b      []byte
	id, is string
} {
	unknown, known := ua.NewNumericNodeID(61, 4711), ua.ExtensionObjectTypeID(&ua.BrokerWriterGroupTransportDataType{}).NodeID
	type row = struct {
		b      []byte
		id, is string
	}
	return map[string]row{
		"unknown type, body":             {eoBytes(t, unknown, 1, 2, 1, 2), "ns=61;i=4711", "a body that was not decoded"},
		"unknown type, zero-length body": {eoBytes(t, unknown, 1, 0), "ns=61;i=4711", "a type without a body"},
		"unknown type, null body":        {eoBytes(t, unknown, 1, -1), "ns=61;i=4711", "a type without a body"},
		"unknown type, no body":          {eoBytes(t, unknown, 0, -2), "ns=61;i=4711", "a type without a body"},
		"unknown type, XML":              {eoBytes(t, unknown, 2, 4, '<', 'a', '/', '>'), "ns=61;i=4711", "an XML body"},
		"unknown type, empty XML":        {eoBytes(t, unknown, 2, 0), "ns=61;i=4711", "an XML body"},
		"known type, XML":                {eoBytes(t, known, 2, 4, '<', 'a', '/', '>'), known.String(), "an XML body"},
		"known type, zero-length body":   {eoBytes(t, known, 1, 0), known.String(), "a type without a body"},
		"known type, no body":            {eoBytes(t, known, 0, -2), known.String(), "a type without a body"},
		"null type, body":                {eoBytes(t, ua.NewTwoByteNodeID(0), 1, 1, 7), "i=0", "a body that was not decoded"},
		"null type, zero-length body":    {eoBytes(t, ua.NewTwoByteNodeID(0), 1, 0), "i=0", "an encoding without a type"},
		"registered vendor type":         {eoBytes(t, vendorTransportID, 1, 4, 1, 0, 0, 0), vendorTransportID.String(), "a *pubsub.vendorTransportSettings is not supported for a "},
	}
}

// transportSettingsAt is the five places of a configuration with
// TransportSettings.
var transportSettingsAt = map[string]struct {
	kind ComponentKind
	path string
	set  func(c *ua.PubSubConnectionDataType, eo *ua.ExtensionObject)
}{
	"connection": {KindConnection, `connection "c"`,
		func(c *ua.PubSubConnectionDataType, eo *ua.ExtensionObject) { c.TransportSettings = eo }},
	"writer group": {KindWriterGroup, `connection "c": writer group "wg"`,
		func(c *ua.PubSubConnectionDataType, eo *ua.ExtensionObject) { c.WriterGroups[0].TransportSettings = eo }},
	"writer": {KindDataSetWriter, `connection "c": writer group "wg": writer "w"`,
		func(c *ua.PubSubConnectionDataType, eo *ua.ExtensionObject) {
			c.WriterGroups[0].DataSetWriters[0].TransportSettings = eo
		}},
	"reader group": {KindReaderGroup, `connection "c": reader group "rg"`,
		func(c *ua.PubSubConnectionDataType, eo *ua.ExtensionObject) { c.ReaderGroups[0].TransportSettings = eo }},
	"reader": {KindDataSetReader, `connection "c": reader group "rg": reader "r"`,
		func(c *ua.PubSubConnectionDataType, eo *ua.ExtensionObject) {
			c.ReaderGroups[0].DataSetReaders[0].TransportSettings = eo
		}},
}

func tsConnection(broker bool) *ua.PubSubConnectionDataType {
	c := UDPConnection("c", "opc.udp://239.0.0.1:4840", uint16(1))
	w, r := DataSetWriter("w", 1, ""), DataSetReader("r", uint16(2), 1, 1, nil)
	if broker {
		c = MQTTConnection("c", "mqtt://localhost:1883", uint16(1), MappingUADP)
		SetWriterQueue(w, "q", "")
		SetReaderQueue(r, "q", "")
	}
	return AttachReaderGroups(AttachWriterGroups(c, WriterGroup("wg", 1, time.Second, w)), ReaderGroup("rg", r))
}

// TestTransportSettingsRefused: TransportSettings that the runtime does not
// execute are refused at every level and on every transport with the path of
// the component, the encoding TypeId and the reason: an unknown type with a
// body, a body without bytes or no body, a body that is not decoded, and a
// type that is registered without being supported. The configuration is
// decoded from its bytes.
func TestTransportSettingsRefused(t *testing.T) {
	t.Parallel()
	for at, place := range transportSettingsAt {
		for name, tc := range refusedOnWire(t) {
			for _, broker := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s, %s, broker %v", at, name, broker), func(t *testing.T) {
					t.Parallel()
					c := tsConnection(broker)
					// The bytes of the configuration with the bytes of
					// the TransportSettings in place of a known object.
					mark := ua.NewExtensionObject(&ua.BrokerWriterGroupTransportDataType{QueueName: "\x00mark\x00"})
					place.set(c, mark)
					cfg, err := ua.Encode(NewConfiguration(nil, c))
					require.NoError(t, err)
					markBytes, err := ua.Encode(mark)
					require.NoError(t, err)
					var got ua.PubSubConfigurationDataType
					_, err = ua.Decode(replaceOnce(t, cfg, markBytes, tc.b), &got)
					require.NoError(t, err)

					for what, err := range map[string]error{
						"Validate": Validate(&got),
						"New":      newErr(&got),
					} {
						require.ErrorIs(t, err, ua.StatusBadConfigurationError, what)
						var ce *ConfigError
						require.ErrorAs(t, err, &ce, what)
						require.Equal(t, place.path+": TransportSettings", ce.Path, what)
						require.ErrorContains(t, err, "encoding TypeId "+tc.id+": ", what)
						require.ErrorContains(t, err, tc.is, what)
					}
				})
			}
		}
	}
}

func newErr(cfg *ua.PubSubConfigurationDataType) error {
	p, err := New(cfg)
	if err == nil {
		_ = p.Close()
	}
	return err
}

func replaceOnce(t testing.TB, b, old, with []byte) []byte {
	t.Helper()
	s, o := string(b), string(old)
	for i := 0; i+len(o) <= len(s); i++ {
		if s[i:i+len(o)] == o {
			return []byte(s[:i] + string(with) + s[i+len(o):])
		}
	}
	t.Fatal("the bytes to replace are not there")
	return nil
}

// TestTransportSettingsMalformed: a body of a known type that does not decode
// is an error of the decoder, before there is a configuration.
func TestTransportSettingsMalformed(t *testing.T) {
	t.Parallel()
	known := ua.ExtensionObjectTypeID(&ua.DatagramWriterGroupTransport2DataType{}).NodeID
	_, err := ua.Decode(eoBytes(t, known, 1, 1, 1), new(ua.ExtensionObject))
	require.Error(t, err)
}

// TestTransportSettingsAbsent: TransportSettings that are absent, or null as
// Part 6 §5.2.2.15 encodes it, are accepted at every level.
func TestTransportSettingsAbsent(t *testing.T) {
	t.Parallel()
	for at, place := range transportSettingsAt {
		for name, eo := range map[string]*ua.ExtensionObject{
			"nil":                   nil,
			"null":                  ua.NewExtensionObject(nil),
			"zero":                  {},
			"null on the wire":      fromWire(t, eoBytes(t, ua.NewTwoByteNodeID(0), 0, -2)),
			"null on the wire, i=0": fromWire(t, eoBytes(t, ua.NewFourByteNodeID(0, 0), 0, -2)),
		} {
			c := tsConnection(false)
			place.set(c, eo)
			require.NoError(t, Validate(NewConfiguration(nil, c)), "%s, %s", at, name)
			require.NoError(t, newErr(NewConfiguration(nil, c)), "%s, %s", at, name)
		}
	}
}

// TestTransportSettingsSupported: the standard TransportSettings the runtime
// executes are accepted where they belong, also from the wire, and refused on
// the other transport and at every other level.
func TestTransportSettingsSupported(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		kind   ComponentKind
		broker bool
		v      any
	}{
		{KindConnection, false, &ua.DatagramConnectionTransportDataType{}},
		{KindConnection, false, &ua.DatagramConnectionTransport2DataType{DiscoveryAnnounceRate: 1}},
		{KindConnection, true, &ua.BrokerConnectionTransportDataType{ResourceURI: "mqtts://h:8883"}},
		{KindWriterGroup, false, &ua.DatagramWriterGroupTransportDataType{MessageRepeatCount: 1}},
		{KindWriterGroup, false, &ua.DatagramWriterGroupTransport2DataType{MessageRepeatCount: 1}},
		{KindWriterGroup, true, &ua.BrokerWriterGroupTransportDataType{QueueName: "q", RequestedDeliveryGuarantee: ua.BrokerTransportQoSAtLeastOnce}},
		{KindDataSetWriter, true, &ua.BrokerDataSetWriterTransportDataType{QueueName: "q"}},
		{KindDataSetReader, false, &ua.DatagramDataSetReaderTransportDataType{}},
		{KindDataSetReader, true, &ua.BrokerDataSetReaderTransportDataType{QueueName: "q", RequestedDeliveryGuarantee: ua.BrokerTransportQoSAtLeastOnce}},
	} {
		b, err := ua.Encode(ua.NewExtensionObject(tc.v))
		require.NoError(t, err)
		for at, place := range transportSettingsAt {
			for _, broker := range []bool{false, true} {
				what := fmt.Sprintf("%T at %s, broker %v", tc.v, at, broker)
				c := tsConnection(broker)
				place.set(c, fromWire(t, b))
				err := Validate(NewConfiguration(nil, c))
				if place.kind == tc.kind && broker == tc.broker {
					require.NoError(t, err, what)
					require.NoError(t, newErr(NewConfiguration(nil, c)), what)
					continue
				}
				var ce *ConfigError
				require.ErrorAs(t, err, &ce, what)
				require.Equal(t, place.path+": TransportSettings", ce.Path, what)
				require.ErrorContains(t, err, extobj.TypeID(ua.NewExtensionObject(tc.v)), what)
			}
		}
	}
}

// TestTransportSettingsRefusedUpdate: adding a component with TransportSettings
// that are refused, at every level, changes nothing in the runtime, and its
// DataSets keep flowing.
func TestTransportSettingsRefusedUpdate(t *testing.T) {
	t.Parallel()
	pub, _, ds, rec := pubSubPair(t, 10*time.Millisecond, nil)
	flow := func() {
		t.Helper()
		n := len(rec.dataSets())
		require.Eventually(t, func() bool { return len(rec.dataSets()) > n+2 }, 5*time.Second, time.Millisecond)
	}
	require.NoError(t, ds.Set(nodeA, int32(4710)))
	flow()
	conn := mustID(t, pub, KindConnection, Root, "pub")
	components, before := pub.Components(), pub.Configuration()
	wgid := ComponentID(0)
	for _, c := range components {
		if c.Kind == KindWriterGroup {
			wgid = c.ID
		}
	}
	wg, err := pub.WriterGroupConfig(wgid)
	require.NoError(t, err)
	for name, tc := range refusedOnWire(t) {
		eo := func() *ua.ExtensionObject { return fromWire(t, tc.b) }
		w := DataSetWriter("w2", 99, "")
		w.TransportSettings = eo()
		g := WriterGroup("wg2", 98, time.Second, w)
		r := DataSetReader("r2", uint16(2), 1, 1, nil)
		r.TransportSettings = eo()
		c := memConnection("c2", memURL(t), uint16(8))
		c.TransportSettings = eo()
		own := WriterGroup("wg2", 98, time.Second)
		own.TransportSettings = eo()
		rg := ReaderGroup("rg2")
		rg.TransportSettings = eo()
		for path, add := range map[string]func() (ComponentID, error){
			`connection "c2"`:                                                      func() (ComponentID, error) { return pub.AddConnection(c) },
			`connection "pub": writer group "wg2"`:                                 func() (ComponentID, error) { return pub.AddWriterGroup(conn, own) },
			`connection "pub": writer group "wg2": writer "w2"`:                    func() (ComponentID, error) { return pub.AddWriterGroup(conn, g) },
			fmt.Sprintf(`connection "pub": writer group %q: writer "w2"`, wg.Name): func() (ComponentID, error) { return pub.AddDataSetWriter(wgid, w) },
			`connection "pub": reader group "rg2"`:                                 func() (ComponentID, error) { return pub.AddReaderGroup(conn, rg) },
			`connection "pub": reader group "rg2": reader "r2"`:                    func() (ComponentID, error) { return pub.AddReaderGroup(conn, ReaderGroup("rg2", r)) },
		} {
			_, err := add()
			var ce *ConfigError
			require.ErrorAs(t, err, &ce, name)
			require.Equal(t, path+": TransportSettings", ce.Path, name)
			require.ErrorContains(t, err, "encoding TypeId "+tc.id+": ", name)
		}
	}
	require.Equal(t, components, pub.Components())
	require.Equal(t, before, pub.Configuration())
	require.NoError(t, ds.Set(nodeA, int32(4711)))
	flow()
}
