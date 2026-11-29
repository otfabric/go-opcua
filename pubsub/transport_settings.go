// SPDX-License-Identifier: MIT

package pubsub

import (
	"fmt"
	"reflect"
	"strings"
	"time"

	"github.com/otfabric/go-opcua/internal/extobj"
	"github.com/otfabric/go-opcua/internal/qos"
	"github.com/otfabric/go-opcua/pubsub/transport"
	"github.com/otfabric/go-opcua/ua"
)

// transportSettings is the support of the runtime for a type of
// TransportSettings. The entries of supportedTransportSettings are all there
// is: a type that decodes, because it is registered or because its
// DataTypeDefinition is known, and that has no entry is refused.
type transportSettings struct {
	// broker: the type is of the broker transport mapping (Part 14
	// §6.4.2), else of the datagram one (§6.4.1).
	broker bool
	// check checks the structure v, nil when every value is supported.
	check func(path string, v any) error
}

func settingsOf[T any](broker bool, check func(path string, v *T) error) (reflect.Type, transportSettings) {
	s := transportSettings{broker: broker}
	if check != nil {
		s.check = func(path string, v any) error { return check(path, v.(*T)) }
	}
	return reflect.TypeFor[*T](), s
}

type settingsTable map[reflect.Type]transportSettings

func (t settingsTable) add(typ reflect.Type, s transportSettings) settingsTable {
	t[typ] = s
	return t
}

// supportedTransportSettings is the TransportSettings the runtime executes,
// by the kind of the component. A ReaderGroup has none: Part 14 defines no
// parameters for it, of the datagram (§6.4.1.4) or the broker transport
// mapping (§6.4.2.4).
var supportedTransportSettings = map[ComponentKind]settingsTable{
	KindConnection: settingsTable{}.
		add(settingsOf(false, checkDatagramConnection)).
		add(settingsOf(false, checkDatagramConnection2)).
		add(settingsOf[ua.BrokerConnectionTransportDataType](true, nil)),
	KindWriterGroup: settingsTable{}.
		add(settingsOf[ua.DatagramWriterGroupTransportDataType](false, nil)).
		add(settingsOf(false, checkDatagramWriterGroup2)).
		add(settingsOf[ua.BrokerWriterGroupTransportDataType](true, nil)),
	KindDataSetWriter: settingsTable{}.
		add(settingsOf[ua.BrokerDataSetWriterTransportDataType](true, nil)),
	KindReaderGroup: {},
	KindDataSetReader: settingsTable{}.
		add(settingsOf(false, checkDatagramReader)).
		add(settingsOf[ua.BrokerDataSetReaderTransportDataType](true, nil)),
}

// checkTransportSettings checks the TransportSettings eo of a component of a
// connection on a broker or a datagram transport; path is the path of the
// component. Every component, however it comes into the runtime, is checked
// here.
//
// An absent or null ExtensionObject asks for nothing. Anything else is
// refused unless the runtime executes it: "If no concrete subtype is defined
// for the transport mapping, the field shall be null" (Part 14 §6.2.7.5.1,
// §6.2.6.7.1, §6.2.4.5.1, §6.2.8.2.1, §6.2.9.13.1). That an unknown or
// unsupported subtype is refused, and not skipped, is library policy for
// Part 14, which does not say; for a UAFX Connection a "communication
// configuration [that] cannot be applied" is Bad_ConfigurationError (Part 81
// §6.2.4.3.9.2). The runtime would not do what such TransportSettings ask
// for, and would lose them.
func checkTransportSettings(path string, kind ComponentKind, broker bool, eo *ua.ExtensionObject) error {
	if extobj.Absent(eo) {
		return nil
	}
	path += ": TransportSettings"
	v, problem := extobj.Structure(eo)
	if problem != "" {
		return configErr(path, "%s: %s", extobj.TypeID(eo), problem)
	}
	s, ok := supportedTransportSettings[kind][reflect.TypeOf(v)]
	switch {
	case !ok:
		return configErr(path, "%s: a %T is not supported for a %s", extobj.TypeID(eo), v, kind)
	case s.broker != broker:
		on := "datagram"
		if broker {
			on = "broker"
		}
		return configErr(path, "%s: a %s on a %s connection", extobj.TypeID(eo), strings.TrimPrefix(fmt.Sprintf("%T", v), "*ua."), on)
	case s.check != nil:
		return s.check(path, v)
	}
	return nil
}

func checkDatagramConnection(path string, v *ua.DatagramConnectionTransportDataType) error {
	_, err := datagramDiscoveryOf(path, v)
	return err
}

func checkDatagramConnection2(path string, v *ua.DatagramConnectionTransport2DataType) error {
	if _, err := datagramDiscoveryOf(path, v); err != nil {
		return err
	}
	return checkDatagramQos(path, v.QosCategory, v.DatagramQos, qos.Both)
}

func checkDatagramWriterGroup2(path string, v *ua.DatagramWriterGroupTransport2DataType) error {
	if eoValue(v.Address) != nil {
		return configErr(path, "DatagramWriterGroupTransport2DataType: an Address of the writer group is not supported")
	}
	return checkDatagramQos(path, v.QosCategory, v.DatagramQos, qos.Transmit)
}

// checkDatagramReader checks the datagram TransportSettings of a
// DataSetReader (Part 14 §6.4.1.6). The runtime receives from the address of
// the connection, best effort, and selects by the ids of the reader: an
// Address, which "overwrites the Address on the PubSubConnection"
// (§6.4.1.6.1), a QoS and a Topic (§6.4.1.6.4) are refused.
func checkDatagramReader(path string, v *ua.DatagramDataSetReaderTransportDataType) error {
	switch {
	case v.Address != nil && (eoValue(v.Address) != nil || len(v.Address.RawBody) > 0):
		return configErr(path, "DatagramDataSetReaderTransportDataType: an Address of the reader is not supported")
	case v.Topic != "":
		return configErr(path, "DatagramDataSetReaderTransportDataType: a Topic is not supported")
	}
	return checkDatagramQos(path, v.QosCategory, v.DatagramQos, qos.Receive)
}

// checkDatagramQos checks the QosCategory and DatagramQos of the datagram
// TransportSettings of a PubSubConnection (Part 14 §6.4.1.2.5, §6.4.1.2.6),
// a WriterGroup (§6.4.1.3.5, §6.4.1.3.6) or a DataSetReader (§6.4.1.6.2,
// §6.4.1.6.3), by the direction d. A QoS that the library cannot provide is
// refused; it is never sent or received best effort. path is the path of the
// TransportSettings.
func checkDatagramQos(path, category string, datagramQos []*ua.ExtensionObject, d qos.Direction) error {
	s, e := qos.Parse(category, datagramQos, d)
	if e == nil {
		e = s.Unsupported()
	}
	if e != nil {
		return configErr(path+"."+e.Field, "%s", e.Msg)
	}
	return nil
}

// datagramDiscovery is the discovery configuration of a datagram
// connection: DatagramConnectionTransportDataType (Part 14 §6.4.1.2.2) and
// DatagramConnectionTransport2DataType (§6.4.1.2.3).
type datagramDiscovery struct {
	// url and iface are the DiscoveryAddress, empty without.
	url, iface string
	// announce is the DiscoveryAnnounceRate: the interval of the cyclic
	// announcements, 0 for announcements only in answer to probes.
	announce time.Duration
	// maxSize is the DiscoveryMaxMessageSize, 0 for the transport
	// default.
	maxSize int
}

// datagramDiscoveryOf returns the discovery configuration of the structure v
// of the TransportSettings of a connection, none for another type.
func datagramDiscoveryOf(path string, v any) (datagramDiscovery, error) {
	var d datagramDiscovery
	var addr *ua.ExtensionObject
	switch ts := v.(type) {
	case *ua.DatagramConnectionTransportDataType:
		addr = ts.DiscoveryAddress
	case *ua.DatagramConnectionTransport2DataType:
		addr = ts.DiscoveryAddress
		// DiscoveryAnnounceRate is in seconds (§6.4.1.2.3).
		d.announce = time.Duration(ts.DiscoveryAnnounceRate) * time.Second
		d.maxSize = int(ts.DiscoveryMaxMessageSize)
	}
	switch a := eoValue(addr).(type) {
	case nil:
	case *ua.NetworkAddressURLDataType:
		if a.URL != "" {
			if _, err := transport.Scheme(a.URL); err != nil {
				return d, configErr(path+".DiscoveryAddress", "%v", err)
			}
		}
		d.url, d.iface = a.URL, a.NetworkInterface
	default:
		return d, configErr(path+".DiscoveryAddress", "DiscoveryAddress must be a NetworkAddressUrlDataType")
	}
	return d, nil
}
