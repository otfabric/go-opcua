// SPDX-License-Identifier: MIT

package pubsub

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"

	"github.com/otfabric/go-opcua/internal/extobj"
	"github.com/otfabric/go-opcua/internal/qos"
	"github.com/otfabric/go-opcua/pubsub/transport"
	"github.com/otfabric/go-opcua/pubsub/transport/udp"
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
		add(settingsOf(true, checkBrokerWriterGroup)),
	KindDataSetWriter: settingsTable{}.
		add(settingsOf(true, checkBrokerWriter)),
	KindReaderGroup: {},
	KindDataSetReader: settingsTable{}.
		add(settingsOf(false, checkDatagramReader)).
		add(settingsOf(true, checkBrokerReader)),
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
	path += ": TransportSettings"
	v, err := structureOf(path, eo)
	if v == nil || err != nil {
		return err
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
		return notSupported(path, eo, fmt.Sprintf("on a %s connection", on))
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

// checkDatagramWriterGroup2 checks the Address and the QoS. The Topic is a name
// for "the data stream produced by the WriterGroup within a Message Oriented
// Middleware" (Part 14 §6.4.1.3.8), which no field of a datagram carries (§7.3.2,
// §7.3.3): Subscribers find it in the configuration and its announcements.
func checkDatagramWriterGroup2(path string, v *ua.DatagramWriterGroupTransport2DataType) error {
	if _, err := groupAddressOf(path, v); err != nil {
		return err
	}
	return checkDatagramQos(path, v.QosCategory, v.DatagramQos, qos.Transmit)
}

// groupAddressOf returns the URL of the Address of the datagram
// TransportSettings of a WriterGroup (Part 14 §6.4.1.3.4), "" without.
func groupAddressOf(path string, ts *ua.DatagramWriterGroupTransport2DataType) (string, error) {
	path += ".Address"
	url, _, ok, err := networkAddressOf(path, ts.Address)
	if err != nil {
		return "", err
	}
	if ok && url == "" {
		return "", configErr(path, "must be a NetworkAddressUrlDataType with a Url")
	}
	return url, nil
}

// checkGroupAddress checks that the Address of a WriterGroup is one of the
// transport of its connection: it "overwrites the Address on the
// PubSubConnection" (Part 14 §6.4.1.3.4).
func checkGroupAddress(path, connURL string, wg *ua.WriterGroupDataType) error {
	if err := checkNotDiscovery(path, connURL); err != nil {
		return err
	}
	ts, ok := eoValue(wg.TransportSettings).(*ua.DatagramWriterGroupTransport2DataType)
	if !ok {
		return nil
	}
	path += ": TransportSettings"
	url, err := groupAddressOf(path, ts)
	if err != nil || url == "" {
		return err
	}
	have, _ := transport.Scheme(connURL)
	want, err := transport.Scheme(url)
	if err != nil {
		return configErr(path+".Address", "%v", err)
	}
	if have != want {
		return configErr(path+".Address", "a %s URL on a %s connection", want, have)
	}
	return checkNotDiscovery(path+".Address", url)
}

// unicastLocalhost reports whether the address of a connection is the one of
// UDP unicast: "The hostname for the Url in the PubSubConnection Address
// parameter is set to 'localhost'" (Part 14 §7.3.2.3). A connection without a
// host has no destination either.
func unicastLocalhost(url string) bool {
	host, _, err := udp.ParseURL(url)
	return err == nil && (host == "" || strings.EqualFold(host, "localhost"))
}

var (
	errGroupAddress   = errors.New("pubsub: the WriterGroup of a multicast or broadcast connection has an Address (Part 14 §7.3.2.2)")
	errNoGroupAddress = errors.New("pubsub: the WriterGroup of a unicast connection has no Address (Part 14 §7.3.2.3)")
)

// groupAddressError returns why a WriterGroup is in the Error state for its
// Address. UDP multicast and broadcast: "If an Address is configured on a
// WriterGroup, the WriterGroup PubSubState shall be Error" (Part 14 §7.3.2.2).
// UDP unicast: "If no Address is configured on a WriterGroup, the WriterGroup
// PubSubState shall be Error" (§7.3.2.3), for a connection with the address
// 'localhost' it prescribes. One that names another unicast host sends there
// without an Address of the group, which is an extension of the library. p.mu
// is held.
func groupAddressError(g *writerGroup) error {
	c := g.conn
	if scheme, _ := transport.Scheme(c.url); scheme != udp.Scheme {
		return nil
	}
	switch {
	case !unicast(c) && g.url != "":
		return errGroupAddress
	case g.url == "" && unicastLocalhost(c.url):
		return errNoGroupAddress
	}
	return nil
}

// checkDatagramReader checks the datagram TransportSettings of a
// DataSetReader (Part 14 §6.4.1.6). The runtime selects by the ids of the
// reader: a Topic, "the unique name of the data stream from the Publisher"
// (§6.4.1.6.4), is refused, as no field of a datagram has it, and so is a QoS.
func checkDatagramReader(path string, v *ua.DatagramDataSetReaderTransportDataType) error {
	if _, err := readerAddressOf(path, v); err != nil {
		return err
	}
	if v.Topic != "" {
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
	// url and iface are the DiscoveryAddress, empty without; std tells that
	// it is the default one.
	url, iface string
	std        bool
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
	path += ".DiscoveryAddress"
	url, iface, _, err := networkAddressOf(path, addr)
	if err != nil {
		return d, err
	}
	if url != "" {
		if _, err := transport.Scheme(url); err != nil {
			return d, configErr(path, "%v", err)
		}
	}
	d.url, d.iface = url, iface
	return d, nil
}

// unicast tells whether a UDP connection has neither a multicast nor a
// broadcast address. p.mu is held.
func unicast(c *connection) bool {
	if c.tcUnicastKnown {
		// The name of the address is resolved.
		return c.tcUnicast
	}
	return !c.shared
}

// transportUnicast asks an open transport whether its address is unicast
// (interface{ Unicast() bool }); known is false if it cannot tell. A transport
// is application code: p.mu is not held.
func (p *PubSub) transportUnicast(tc transport.Connection) (unicast, known bool) {
	u, ok := rawConn(tc).(interface{ Unicast() bool })
	if !ok {
		return false, false
	}
	if p.protect("transport Unicast", func() { unicast = u.Unicast() }) {
		return false, false
	}
	return unicast, true
}
