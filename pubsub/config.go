// SPDX-License-Identifier: MIT

package pubsub

import (
	"fmt"
	"math"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/otfabric/go-opcua/internal/keyservices"
	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/pubsub/transport"
	"github.com/otfabric/go-opcua/pubsub/transport/eth"
	mqtttransport "github.com/otfabric/go-opcua/pubsub/transport/mqtt"
	"github.com/otfabric/go-opcua/pubsub/transport/udp"
	"github.com/otfabric/go-opcua/ua"
)

// Default content masks, used when a group or writer has no message settings.
const (
	DefaultUADPNetworkMessageContentMask = ua.UADPNetworkMessageContentMaskPublisherID |
		ua.UADPNetworkMessageContentMaskGroupHeader |
		ua.UADPNetworkMessageContentMaskWriterGroupID |
		ua.UADPNetworkMessageContentMaskGroupVersion |
		ua.UADPNetworkMessageContentMaskNetworkMessageNumber |
		ua.UADPNetworkMessageContentMaskSequenceNumber |
		ua.UADPNetworkMessageContentMaskPayloadHeader
	DefaultUADPDataSetMessageContentMask = ua.UADPDataSetMessageContentMaskTimestamp |
		ua.UADPDataSetMessageContentMaskStatus |
		ua.UADPDataSetMessageContentMaskMajorVersion |
		ua.UADPDataSetMessageContentMaskMinorVersion |
		ua.UADPDataSetMessageContentMaskSequenceNumber
	DefaultJSONNetworkMessageContentMask = ua.JSONNetworkMessageContentMaskNetworkMessageHeader |
		ua.JSONNetworkMessageContentMaskDataSetMessageHeader |
		ua.JSONNetworkMessageContentMaskPublisherID |
		ua.JSONNetworkMessageContentMaskWriterGroupName
	DefaultJSONDataSetMessageContentMask = ua.JSONDataSetMessageContentMaskDataSetWriterID |
		ua.JSONDataSetMessageContentMaskMetaDataVersion |
		ua.JSONDataSetMessageContentMaskSequenceNumber |
		ua.JSONDataSetMessageContentMaskTimestamp |
		ua.JSONDataSetMessageContentMaskStatus |
		ua.JSONDataSetMessageContentMaskMessageType
)

// clone deep-copies a configuration structure through the binary encoding.
func clone[T any](v *T) (*T, error) {
	if v == nil {
		return nil, nil
	}
	b, err := ua.Encode(v)
	if err != nil {
		return nil, err
	}
	out := new(T)
	if _, err := ua.Decode(b, out); err != nil {
		return nil, err
	}
	return out, nil
}

// eoValue returns the decoded body of an ExtensionObject, nil if there is
// none: also for a nil pointer of a structure type, which the type switches
// on the body would otherwise take for a structure.
func eoValue(eo *ua.ExtensionObject) any {
	if eo == nil || eo.Value == nil {
		return nil
	}
	if v := reflect.ValueOf(eo.Value); v.Kind() == reflect.Pointer && v.IsNil() {
		return nil
	}
	return eo.Value
}

// variantValue returns the value of a Variant, nil for a nil or empty one.
func variantValue(v *ua.Variant) any {
	if v == nil {
		return nil
	}
	return v.Value()
}

// publisherIDOf converts the PublisherId of a connection or a reader; ok is
// false for an empty PublisherId.
func publisherIDOf(v *ua.Variant) (id message.PublisherID, ok bool, err error) {
	if variantValue(v) == nil {
		return message.PublisherID{}, false, nil
	}
	id, err = message.PublisherIDFromVariant(v)
	if err != nil {
		return message.PublisherID{}, false, err
	}
	return id, true, nil
}

// PublisherIDVariant converts a Go value to the Variant of a PublisherId:
// byte, uint16, uint32, uint64 and string are kept, other integers become
// UInt16, UInt32 or UInt64 depending on their value.
func PublisherIDVariant(v any) (*ua.Variant, error) {
	switch x := v.(type) {
	case nil:
		return nil, nil
	case *ua.Variant:
		if _, _, err := publisherIDOf(x); err != nil {
			return nil, err
		}
		return x, nil
	case message.PublisherID:
		if err := x.Validate(); err != nil {
			return nil, err
		}
		return x.Variant(), nil
	case byte, uint16, uint32, uint64, string:
		return ua.MustVariant(x), nil
	case int:
		if x < 0 {
			return nil, fmt.Errorf("pubsub: negative PublisherId %d", x)
		}
		return uintPublisherID(uint64(x)), nil
	case int32:
		if x < 0 {
			return nil, fmt.Errorf("pubsub: negative PublisherId %d", x)
		}
		return uintPublisherID(uint64(x)), nil
	case int64:
		if x < 0 {
			return nil, fmt.Errorf("pubsub: negative PublisherId %d", x)
		}
		return uintPublisherID(uint64(x)), nil
	}
	return nil, fmt.Errorf("pubsub: PublisherId of type %T is not allowed", v)
}

func uintPublisherID(n uint64) *ua.Variant {
	switch {
	case n <= math.MaxUint16:
		return ua.MustVariant(uint16(n))
	case n <= math.MaxUint32:
		return ua.MustVariant(uint32(n))
	default:
		return ua.MustVariant(n)
	}
}

// connectionProperties returns the ConnectionProperties of a connection
// by name. Strings are taken as they are; Booleans and integers, which the
// MQTT connection properties of Part 14 §7.3.4.4 Table 202 use, as their
// text. Other values are left out.
func connectionProperties(kvs []*ua.KeyValuePair) map[string]string {
	props := map[string]string{}
	for _, kv := range kvs {
		if kv == nil || kv.Key == nil {
			continue
		}
		switch v := variantValue(kv.Value).(type) {
		case string:
			props[kv.Key.Name] = v
		case bool:
			props[kv.Key.Name] = strconv.FormatBool(v)
		case uint8, uint16, uint32, uint64, int8, int16, int32, int64:
			props[kv.Key.Name] = fmt.Sprint(v)
		}
	}
	return props
}

// builtinSchemeProfiles are the transport profiles the URL schemes of the
// built-in transports implement. Other schemes (transports registered by
// the application) take any profile.
var builtinSchemeProfiles = map[string][]string{
	"opc.udp": {transport.ProfileUDPUADP},
	"opc.eth": {transport.ProfileEthUADP},
	"mqtt":    {transport.ProfileMQTTUADP, transport.ProfileMQTTJSON},
	"mqtts":   {transport.ProfileMQTTUADP, transport.ProfileMQTTJSON},
	"amqp":    {transport.ProfileAMQPUADP, transport.ProfileAMQPJSON},
	"amqps":   {transport.ProfileAMQPUADP, transport.ProfileAMQPJSON},
}

// isBroker reports whether a connection uses a broker transport (MQTT,
// Part 14 §7.3.5, or AMQP, §7.3.4).
func isBroker(profile, url string) bool {
	switch profile {
	case transport.ProfileMQTTJSON, transport.ProfileMQTTUADP, transport.ProfileAMQPJSON, transport.ProfileAMQPUADP:
		return true
	}
	switch scheme, _ := transport.Scheme(url); scheme {
	case "mqtt", "mqtts", "amqp", "amqps":
		return true
	}
	return false
}

// isJSONProfile reports whether a transport profile uses the JSON message
// mapping.
func isJSONProfile(profile string) bool {
	return profile == transport.ProfileMQTTJSON || profile == transport.ProfileAMQPJSON
}

// connectionURL returns the address of a connection.
func connectionURL(c *ua.PubSubConnectionDataType) (url, iface string, ok bool) {
	switch a := eoValue(c.Address).(type) {
	case *ua.NetworkAddressURLDataType:
		return a.URL, a.NetworkInterface, a.URL != ""
	}
	return "", "", false
}

// sharedAddress tells whether the address of a datagram connection reaches
// the publishers and the subscribers alike, so that a publisher can listen
// on it for discovery probes: a multicast group, a broadcast address, or a
// transport other than UDP. A unicast UDP address is the subscriber's: a
// publisher binding it would take its datagrams.
func sharedAddress(url string) bool {
	scheme, err := transport.Scheme(url)
	if err != nil {
		return false
	}
	if scheme != udp.Scheme {
		return true
	}
	return udp.Multicast(url) || udp.Broadcast(url)
}

// groupEncoding returns the mapping of a WriterGroup: the type of its
// message settings or, without them, the transport profile.
func groupEncoding(profile string, ms *ua.ExtensionObject) encoding {
	switch eoValue(ms).(type) {
	case *ua.JSONWriterGroupMessageDataType:
		return encJSON
	case *ua.UADPWriterGroupMessageDataType:
		return encUADP
	}
	if isJSONProfile(profile) {
		return encJSON
	}
	return encUADP
}

// readerEncoding returns the mapping a DataSetReader expects.
func readerEncoding(profile string, ms *ua.ExtensionObject) encoding {
	switch eoValue(ms).(type) {
	case *ua.JSONDataSetReaderMessageDataType:
		return encJSON
	case *ua.UADPDataSetReaderMessageDataType:
		return encUADP
	}
	if isJSONProfile(profile) {
		return encJSON
	}
	return encUADP
}

// checkMapping refuses MessageSettings of another message mapping than that of
// the connection: the TransportProfileUri "indicates the transport protocol
// mapping and the message mapping used" (Part 14 §6.2.7.2).
func checkMapping(path, profile string, enc encoding) error {
	if isJSONProfile(profile) == (enc == encJSON) {
		return nil
	}
	name := "UADP"
	if enc == encJSON {
		name = "JSON"
	}
	return configErr(path, "%s MessageSettings do not fit the TransportProfileUri %q", name, profile)
}

// qosOf maps a requested delivery guarantee to the MQTT QoS.
func qosOf(q ua.BrokerTransportQoS, def byte) byte {
	switch q {
	case ua.BrokerTransportQoSBestEffort, ua.BrokerTransportQoSAtMostOnce:
		return 0
	case ua.BrokerTransportQoSAtLeastOnce:
		return 1
	case ua.BrokerTransportQoSExactlyOnce:
		return 2
	case ua.BrokerTransportQoSNotSpecified:
		return def
	}
	return def
}

// duration converts a Duration in milliseconds. One out of range is the
// longest signedDuration has: the result of the conversion itself depends on
// the processor then.
func duration(ms float64) time.Duration {
	if ms <= 0 || math.IsNaN(ms) || math.IsInf(ms, 0) {
		return 0
	}
	return signedDuration(ms)
}

// securityMode normalises a MessageSecurityMode: Invalid means None.
func securityMode(m ua.MessageSecurityMode) ua.MessageSecurityMode {
	if m == ua.MessageSecurityModeInvalid {
		return ua.MessageSecurityModeNone
	}
	return m
}

// Validate checks a PubSub configuration and returns the first problem as a
// [*ConfigError]. A configuration that passes can still fail at run time,
// for example when its transport cannot be opened.
//
// It refuses a SecurityGroupId that WriterGroups, ReaderGroups or DataSetReaders use
// with the SecurityKeyServices of different Security Key Services, whatever
// KeySources the runtime has: a safeguard of this implementation, which has the keys of
// a SecurityGroup by the SecurityGroupId alone, and no rule of Part 14, whose "unique
// key for a SecurityGroup" has the ApplicationUri of the SKS too (§6.2.5.4). Objects
// that name the same SKS, or none, share a SecurityGroup. The
// DefaultSecurityKeyServices are not part of cfg ([WithDefaultSecurityKeyServices]).
func Validate(cfg *ua.PubSubConfigurationDataType) error {
	if cfg == nil {
		return configErr("", "nil configuration")
	}
	pdsNames := dataSets{}
	for i, pds := range cfg.PublishedDataSets {
		path := fmt.Sprintf("published data set %d", i)
		if pds != nil {
			path = fmt.Sprintf("published data set %q", pds.Name)
		}
		if err := validatePublishedDataSet(path, pds); err != nil {
			return err
		}
		if _, dup := pdsNames[pds.Name]; dup {
			return configErr(path, "duplicate name")
		}
		pdsNames[pds.Name] = sourceKind(pds.DataSetSource)
	}
	connNames := map[string]bool{}
	udpAddrs := map[string]string{}
	ids := newUsedIDs()
	for i, c := range cfg.Connections {
		path := fmt.Sprintf("connection %d", i)
		if c != nil {
			path = fmt.Sprintf("connection %q", c.Name)
		}
		if err := validateConnection(path, c, pdsNames); err != nil {
			return err
		}
		if connNames[c.Name] {
			return configErr(path, "duplicate name")
		}
		connNames[c.Name] = true
		for i, a := range udpAddresses(c) {
			if a == "" {
				continue
			}
			if other, dup := udpAddrs[a]; dup && other != c.Name {
				path += ": Address"
				if i > 0 {
					path += " of a DataSetReader"
				}
				return duplicateAddress(path, other)
			}
			udpAddrs[a] = c.Name
		}
		if err := ids.add(c); err != nil {
			return err
		}
	}
	return checkKeyServices(keyservices.Uses(cfg, nil))
}

// checkKeyServices refuses a SecurityGroupId that is used with several Security Key
// Services. Part 14 allows that ("The combination of SecurityGroupId and SKS
// ApplicationUri is the unique key for a SecurityGroup in a PubSub application",
// §6.2.5.4): it is a safeguard of this implementation, which has the keys of a
// SecurityGroup by the SecurityGroupId alone, so that those of one SKS never pass
// for those of another.
func checkKeyServices(uses []keyservices.Use) error {
	if c := keyservices.Check(uses); c != nil {
		return configErr(c.Second.Path(), "%s", c.Error())
	}
	return nil
}

// defaultKeyServices are the DefaultSecurityKeyServices of
// WithDefaultSecurityKeyServices, nil without. It calls application code:
// p.mu is not held.
func (p *PubSub) defaultKeyServices() (defaults []*ua.EndpointDescription) {
	if f := p.opts.defaultKeyServices; f != nil {
		p.protect("WithDefaultSecurityKeyServices", func() { defaults = f() })
	}
	return defaults
}

// checkKeyServicesLocked is checkKeyServices of the runtime with added, with
// the DefaultSecurityKeyServices defaults (defaultKeyServices). p.mu is held.
func (p *PubSub) checkKeyServicesLocked(defaults []*ua.EndpointDescription, added func(defaults []*ua.EndpointDescription) []keyservices.Use) error {
	more := added(defaults)
	if len(more) == 0 {
		return nil
	}
	var uses []keyservices.Use
	for _, c := range p.conns {
		for _, g := range c.wgs {
			uses = append(uses, keyservices.WriterGroup(c.name, g.cfg, defaults)...)
		}
		for _, g := range c.rgs {
			uses = append(uses, keyservices.ReaderGroup(c.name, g.cfg, defaults)...)
			for _, r := range g.readers {
				uses = append(uses, keyservices.Reader(c.name, g.cfg, r.cfg, defaults)...)
			}
		}
	}
	return checkKeyServices(append(uses, more...))
}

// udpAddressOf identifies the Address of a UDP connection, whatever the notation
// of its URL: a multicast group, a broadcast address or the receive port of
// unicast. It is "" for another transport, and for the unicast host that the
// WriterGroups without an Address of their own send to: that Address, an
// extension of the library, is a destination, where Part 14 has localhost.
func udpAddressOf(url, iface string) string {
	host, port, err := udp.ParseURL(url)
	if err != nil || (!sharedAddress(url) && !unicastLocalhost(url)) {
		return ""
	}
	if a, err := netip.ParseAddr(host); err == nil {
		host = a.Unmap().String()
	}
	return fmt.Sprintf("%s|%d|%s", strings.ToLower(host), port, iface)
}

// duplicateAddress refuses a second UDP connection with an Address: "A
// PubSubConnection for UDP shall have a unique Address across all
// PubSubConnections of an OPC UA Application" (Part 14 §7.3.2.1).
func duplicateAddress(path, other string) error {
	return configErr(path, "is that of connection %q: the Address of a UDP connection is unique", other)
}

func validatePublishedDataSet(path string, pds *ua.PublishedDataSetDataType) error {
	if pds == nil {
		return configErr(path, "nil published data set")
	}
	if pds.Name == "" {
		return configErr(path, "Name is empty")
	}
	source, err := structureOf(path+": DataSetSource", pds.DataSetSource)
	if err != nil {
		return err
	}
	switch src := source.(type) {
	case nil:
		// An empty data set: its writers send only keep-alive messages.
		if md := pds.DataSetMetaData; md != nil && len(md.Fields) > 0 {
			return configErr(path, "DataSetMetaData has %d fields but there is no DataSetSource", len(md.Fields))
		}
	case *ua.PublishedDataItemsDataType:
		if err := checkFieldCount(path, len(src.PublishedData)); err != nil {
			return err
		}
		for i, v := range src.PublishedData {
			if v == nil || v.PublishedVariable == nil {
				return configErr(path, "PublishedData[%d]: no PublishedVariable", i)
			}
			if v.AttributeID == 0 {
				return configErr(path, "PublishedData[%d]: AttributeId is 0 (use ua.AttributeIDValue)", i)
			}
			if v.IndexRange != "" {
				if _, err := ua.ParseNumericRanges(v.IndexRange); err != nil {
					return configErr(path, "PublishedData[%d]: IndexRange %q: %v", i, v.IndexRange, err)
				}
			}
		}
		if md := pds.DataSetMetaData; md != nil && len(md.Fields) > 0 && len(md.Fields) != len(src.PublishedData) {
			return configErr(path, "DataSetMetaData has %d fields for %d published variables", len(md.Fields), len(src.PublishedData))
		}
		if err := validateFieldNames(path, pds.DataSetMetaData); err != nil {
			return err
		}
	case *ua.PublishedActionDataType:
		return validateActionSource(path, pds, src.RequestDataSetMetaData, src.ActionTargets)
	case *ua.PublishedActionMethodDataType:
		if len(src.ActionMethods) != len(src.ActionTargets) {
			return configErr(path, "%d ActionMethods for %d ActionTargets", len(src.ActionMethods), len(src.ActionTargets))
		}
		for i, m := range src.ActionMethods {
			if m == nil || m.ObjectID == nil || m.MethodID == nil || m.MethodID.Equal(ua.NewNumericNodeID(0, 0)) {
				return configErr(path, "ActionMethods[%d] needs an ObjectId and a MethodId", i)
			}
		}
		return validateActionSource(path, pds, src.RequestDataSetMetaData, src.ActionTargets)
	case *ua.PublishedEventsDataType:
		if src.EventNotifier == nil {
			return configErr(path, "PublishedEvents without EventNotifier")
		}
		if len(src.SelectedFields) == 0 {
			return configErr(path, "PublishedEvents without SelectedFields")
		}
		if err := checkFieldCount(path, len(src.SelectedFields)); err != nil {
			return err
		}
		if md := pds.DataSetMetaData; md != nil && len(md.Fields) > 0 && len(md.Fields) != len(src.SelectedFields) {
			return configErr(path, "DataSetMetaData has %d fields for %d selected fields", len(md.Fields), len(src.SelectedFields))
		}
		if err := validateFieldNames(path, pds.DataSetMetaData); err != nil {
			return err
		}
	default:
		return notSupported(path+": DataSetSource", pds.DataSetSource, "is not supported")
	}
	return nil
}

// dataSets are the names of the PublishedDataSets of a configuration, each
// with the kind of its DataSetSource.
type dataSets map[string]dataSetKind

type dataSetKind uint8

const (
	dataSetItems dataSetKind = iota
	dataSetEvents
	dataSetAction
)

func sourceKind(src *ua.ExtensionObject) dataSetKind {
	if isActionSource(src) {
		return dataSetAction
	}
	if _, ok := eoValue(src).(*ua.PublishedEventsDataType); ok {
		return dataSetEvents
	}
	return dataSetItems
}

// isActionSource reports whether a DataSetSource is a PublishedAction (or a
// PublishedActionMethod).
func isActionSource(src *ua.ExtensionObject) bool {
	switch eoValue(src).(type) {
	case *ua.PublishedActionDataType, *ua.PublishedActionMethodDataType:
		return true
	}
	return false
}

func hasActionWriter(ws []*ua.DataSetWriterDataType, pds dataSets) bool {
	for _, w := range ws {
		if w != nil && pds[w.DataSetName] == dataSetAction {
			return true
		}
	}
	return false
}

// validateActionSource checks a PublishedAction (Part 14 §6.2.3.10.3 in
// 1.05): its Action targets with unique ids, and the field names of the
// request and the response DataSetMetaData.
func validateActionSource(path string, pds *ua.PublishedDataSetDataType, request *ua.DataSetMetaDataType, targets []*ua.ActionTargetDataType) error {
	if len(targets) == 0 {
		return configErr(path, "a PublishedAction needs ActionTargets")
	}
	ids := map[uint16]bool{}
	for i, t := range targets {
		if t == nil {
			return configErr(path, "ActionTargets[%d] is nil", i)
		}
		if ids[t.ActionTargetID] {
			return configErr(path, "ActionTargetId %d is used twice", t.ActionTargetID)
		}
		ids[t.ActionTargetID] = true
	}
	if err := validateFieldNames(path+": RequestDataSetMetaData", request); err != nil {
		return err
	}
	return validateFieldNames(path, pds.DataSetMetaData)
}

// checkFieldCount checks the number of fields of a published data set: the
// FieldCount and FieldIndex of a UADP DataSetMessage are UInt16 (Part 14
// §7.2.4.5), so a larger data set cannot be published.
func checkFieldCount(path string, n int) error {
	if n > math.MaxUint16 {
		return configErr(path, "%d fields, at most %d fit into a DataSetMessage", n, math.MaxUint16)
	}
	return nil
}

func validateFieldNames(path string, md *ua.DataSetMetaDataType) error {
	if md == nil {
		return nil
	}
	seen := map[string]bool{}
	for i, f := range md.Fields {
		if f == nil {
			return configErr(path, "DataSetMetaData field %d is nil", i)
		}
		if f.Name == "" {
			continue
		}
		if seen[f.Name] {
			return configErr(path, "DataSetMetaData field name %q is used twice", f.Name)
		}
		seen[f.Name] = true
	}
	return nil
}

func validateConnection(path string, c *ua.PubSubConnectionDataType, pds dataSets) error {
	if c == nil {
		return configErr(path, "nil connection")
	}
	if c.Name == "" {
		return configErr(path, "Name is empty")
	}
	pub, hasPub, err := publisherIDOf(c.PublisherID)
	if err != nil {
		return configErr(path, "PublisherId: %v", err)
	}
	if hasPub && pub.Num == 0 && pub.Str == "" {
		// "A zero UInteger and a Null or empty String are invalid
		// PublisherIds" (Part 14 §6.2.7.1).
		return configErr(path, "%s is invalid, a zero UInteger or an empty String: configure another one, or none for the default PublisherId", publisherText(pub))
	}
	switch c.TransportProfileURI {
	case transport.ProfileUDPUADP, transport.ProfileMQTTUADP, transport.ProfileMQTTJSON, transport.ProfileEthUADP,
		transport.ProfileAMQPUADP, transport.ProfileAMQPJSON:
	case "":
		return configErr(path, "TransportProfileUri is empty")
	default:
		return configErr(path, "unknown TransportProfileUri %q", c.TransportProfileURI)
	}
	url, iface, _, err := networkAddressOf(path+": Address", c.Address)
	if err != nil {
		return err
	}
	if url == "" {
		return configErr(path, "Address must be a NetworkAddressUrlDataType with a Url")
	}
	scheme, err := transport.Scheme(url)
	if err != nil {
		return configErr(path, "Address: %v", err)
	}
	if ps, ok := builtinSchemeProfiles[strings.ToLower(scheme)]; ok && !slices.Contains(ps, c.TransportProfileURI) {
		return configErr(path, "Address: a %s URL does not fit the TransportProfileUri %q", scheme, c.TransportProfileURI)
	}
	if c.TransportProfileURI == transport.ProfileEthUADP {
		// Part 14 §7.3.3: opc.eth://<host>[:<VID>[.<PCP>]] on the
		// interface the NetworkInterface names. UADP only: the JSON
		// mapping needs a broker, which the checks below enforce.
		if _, err := eth.ParseURL(url); err != nil {
			return configErr(path, "Address: %v", err)
		}
		if iface == "" {
			return configErr(path, "Address: an Ethernet connection needs a NetworkInterface")
		}
	}
	broker := isBroker(c.TransportProfileURI, url)
	if broker && len(c.ConnectionProperties) > 0 {
		if err := mqtttransport.CheckProperties(connectionProperties(c.ConnectionProperties)); err != nil {
			return configErr(path, "ConnectionProperties: %v", err)
		}
	}
	if jsonCompressed(c) && c.TransportProfileURI != transport.ProfileMQTTJSON {
		// Part 14 §7.3.4.9.1 defines the compressed content type for
		// MQTT 5.0 only.
		return configErr(path, "ConnectionProperties: JsonCompression %q needs the transport profile %s", "gzip", transport.ProfileMQTTJSON)
	}
	if err := checkTransportSettings(path, KindConnection, broker, c.TransportSettings); err != nil {
		return err
	}
	wgNames := map[string]bool{}
	for i, wg := range c.WriterGroups {
		wpath := fmt.Sprintf("%s: writer group %d", path, i)
		if wg != nil {
			wpath = fmt.Sprintf("%s: writer group %q", path, wg.Name)
		}
		if err := validateWriterGroup(wpath, c.TransportProfileURI, broker, c.PublisherID, wg, pds); err != nil {
			return err
		}
		if err := checkGroupAddress(wpath, url, wg); err != nil {
			return err
		}
		if err := checkQueueAuth(wpath, c.TransportSettings, wg, wg.DataSetWriters, pds); err != nil {
			return err
		}
		if wgNames[wg.Name] {
			return configErr(wpath, "duplicate name")
		}
		wgNames[wg.Name] = true
	}
	rgNames := map[string]bool{}
	for i, rg := range c.ReaderGroups {
		rpath := fmt.Sprintf("%s: reader group %d", path, i)
		if rg != nil {
			rpath = fmt.Sprintf("%s: reader group %q", path, rg.Name)
		}
		if err := validateReaderGroup(rpath, c.TransportProfileURI, broker, rg); err != nil {
			return err
		}
		if err := checkNotDiscovery(rpath, url); err != nil {
			return err
		}
		for _, r := range rg.DataSetReaders {
			if err := checkReaderAddress(fmt.Sprintf("%s: reader %q", rpath, r.Name), url, iface, r); err != nil {
				return err
			}
		}
		if rgNames[rg.Name] {
			return configErr(rpath, "duplicate name")
		}
		rgNames[rg.Name] = true
	}
	return nil
}

func validateSecurity(path string, mode ua.MessageSecurityMode, groupID string, enc encoding) error {
	switch securityMode(mode) {
	case ua.MessageSecurityModeNone:
		return nil
	case ua.MessageSecurityModeSign, ua.MessageSecurityModeSignAndEncrypt:
		if groupID == "" {
			return configErr(path, "SecurityMode %v needs a SecurityGroupId", mode)
		}
		if enc == encJSON {
			return configErr(path, "the JSON message mapping has no message security")
		}
		return nil
	case ua.MessageSecurityModeInvalid:
		return nil
	}
	return configErr(path, "invalid SecurityMode %d", mode)
}

func validateWriterGroup(path, profile string, broker bool, pub *ua.Variant, wg *ua.WriterGroupDataType, pds dataSets) error {
	if wg == nil {
		return configErr(path, "nil writer group")
	}
	if wg.Name == "" {
		return configErr(path, "Name is empty")
	}
	if wg.WriterGroupID == 0 {
		return configErr(path, "WriterGroupId must not be 0")
	}
	// A group of Action writers on a reliable transport has the
	// PublishingInterval 0 (Part 14 Table 85 in 1.05): it only answers
	// requests.
	actions := len(wg.DataSetWriters) > 0
	for _, w := range wg.DataSetWriters {
		if w == nil || pds[w.DataSetName] != dataSetAction {
			actions = false
		}
	}
	if !(wg.PublishingInterval > 0 || (actions && wg.PublishingInterval == 0)) || math.IsInf(wg.PublishingInterval, 0) {
		return configErr(path, "PublishingInterval must be > 0 (milliseconds)")
	}
	if wg.KeepAliveTime < 0 || math.IsNaN(wg.KeepAliveTime) || math.IsInf(wg.KeepAliveTime, 0) {
		return configErr(path, "KeepAliveTime must be >= 0 (milliseconds)")
	}
	settings, err := messageSettingsOf(path, KindWriterGroup, wg.MessageSettings)
	if err != nil {
		return err
	}
	enc := groupEncoding(profile, wg.MessageSettings)
	if ms, ok := settings.(*ua.UADPWriterGroupMessageDataType); ok {
		for _, o := range append([]float64{ms.SamplingOffset}, ms.PublishingOffset...) {
			if math.IsNaN(o) || math.IsInf(o, 0) {
				return configErr(path, "SamplingOffset and PublishingOffset must be finite (milliseconds)")
			}
		}
	}
	if enc == encJSON && !broker {
		return configErr(path, "the JSON message mapping needs a broker transport")
	}
	if err := checkMapping(path, profile, enc); err != nil {
		return err
	}
	if err := checkTransportSettings(path, KindWriterGroup, broker, wg.TransportSettings); err != nil {
		return err
	}
	if err := validateSecurity(path, wg.SecurityMode, wg.SecurityGroupID, enc); err != nil {
		return err
	}
	if broker && hasActionWriter(wg.DataSetWriters, pds) {
		// Requests arrive on the queue of the group (Part 14 Table 85).
		if ts, _ := eoValue(wg.TransportSettings).(*ua.BrokerWriterGroupTransportDataType); ts == nil || ts.QueueName == "" {
			return configErr(path, "a writer group of Action writers on a broker connection needs a QueueName (the request queue)")
		}
	}
	names := map[string]bool{}
	ids := map[uint16]string{}
	for i, w := range wg.DataSetWriters {
		wpath := fmt.Sprintf("%s: writer %d", path, i)
		if w != nil {
			wpath = fmt.Sprintf("%s: writer %q", path, w.Name)
		}
		if err := validateWriter(wpath, enc, broker, w, pds); err != nil {
			return err
		}
		if names[w.Name] {
			return configErr(wpath, "duplicate name")
		}
		if other, dup := ids[w.DataSetWriterID]; dup {
			scope := publisherScopeOf(&ua.PubSubConnectionDataType{PublisherID: pub})
			return duplicateID(wpath, "DataSetWriterId", w.DataSetWriterID, fmt.Sprintf("writer %q of the same writer group", other), scope.String())
		}
		names[w.Name] = true
		ids[w.DataSetWriterID] = w.Name
	}
	if actions {
		return nil
	}
	return validateGroupLayout(path, enc, pub, wg, pds)
}

func validateWriter(path string, enc encoding, broker bool, w *ua.DataSetWriterDataType, pds dataSets) error {
	if w == nil {
		return configErr(path, "nil writer")
	}
	if w.Name == "" {
		return configErr(path, "Name is empty")
	}
	if w.DataSetWriterID == 0 {
		return configErr(path, "DataSetWriterId must not be 0")
	}
	if _, ok := pds[w.DataSetName]; w.DataSetName != "" && pds != nil && !ok {
		return configErr(path, "no published data set %q", w.DataSetName)
	}
	settings, err := messageSettingsOf(path, KindDataSetWriter, w.MessageSettings)
	if err != nil {
		return err
	}
	switch settings.(type) {
	case *ua.UADPDataSetWriterMessageDataType:
		if enc != encUADP {
			return configErr(path, "UADP MessageSettings in a JSON writer group")
		}
	case *ua.JSONDataSetWriterMessageDataType:
		if enc != encJSON {
			return configErr(path, "JSON MessageSettings in a UADP writer group")
		}
	}
	if err := checkTransportSettings(path, KindDataSetWriter, broker, w.TransportSettings); err != nil {
		return err
	}
	return nil
}

func validateReaderGroup(path, profile string, broker bool, rg *ua.ReaderGroupDataType) error {
	if rg == nil {
		return configErr(path, "nil reader group")
	}
	if rg.Name == "" {
		return configErr(path, "Name is empty")
	}
	if err := checkTransportSettings(path, KindReaderGroup, broker, rg.TransportSettings); err != nil {
		return err
	}
	if _, err := messageSettingsOf(path, KindReaderGroup, rg.MessageSettings); err != nil {
		return err
	}
	if err := validateSecurity(path, rg.SecurityMode, rg.SecurityGroupID, readerEncoding(profile, nil)); err != nil {
		return err
	}
	names := map[string]bool{}
	for i, r := range rg.DataSetReaders {
		rpath := fmt.Sprintf("%s: reader %d", path, i)
		if r != nil {
			rpath = fmt.Sprintf("%s: reader %q", path, r.Name)
		}
		if err := validateReader(rpath, profile, broker, r); err != nil {
			return err
		}
		if names[r.Name] {
			return configErr(rpath, "duplicate name")
		}
		names[r.Name] = true
	}
	return nil
}

func validateReader(path, profile string, broker bool, r *ua.DataSetReaderDataType) error {
	if r == nil {
		return configErr(path, "nil reader")
	}
	if r.Name == "" {
		return configErr(path, "Name is empty")
	}
	if _, _, err := publisherIDOf(r.PublisherID); err != nil {
		return configErr(path, "PublisherId: %v", err)
	}
	if r.MessageReceiveTimeout < 0 || math.IsNaN(r.MessageReceiveTimeout) || math.IsInf(r.MessageReceiveTimeout, 0) {
		return configErr(path, "MessageReceiveTimeout must be >= 0 (milliseconds)")
	}
	settings, err := messageSettingsOf(path, KindDataSetReader, r.MessageSettings)
	if err != nil {
		return err
	}
	if ms, ok := settings.(*ua.UADPDataSetReaderMessageDataType); ok {
		for _, d := range []float64{ms.PublishingInterval, ms.ReceiveOffset, ms.ProcessingOffset} {
			if math.IsNaN(d) || math.IsInf(d, 0) {
				return configErr(path, "PublishingInterval, ReceiveOffset and ProcessingOffset must be finite (milliseconds)")
			}
		}
	}
	enc := readerEncoding(profile, r.MessageSettings)
	if err := checkMapping(path, profile, enc); err != nil {
		return err
	}
	if err := validateSecurity(path, r.SecurityMode, r.SecurityGroupID, enc); err != nil {
		return err
	}
	if err := checkTransportSettings(path, KindDataSetReader, broker, r.TransportSettings); err != nil {
		return err
	}
	if err := validateReaderLayout(path, enc, r); err != nil {
		return err
	}
	if err := validateFieldNames(path, r.DataSetMetaData); err != nil {
		return err
	}
	nfields := -1
	if r.DataSetMetaData != nil && len(r.DataSetMetaData.Fields) > 0 {
		nfields = len(r.DataSetMetaData.Fields)
	}
	// Without a SubscribedDataSet the DataSets are for the DataSetHandlers.
	subscribed, err := structureOf(path+": SubscribedDataSet", r.SubscribedDataSet)
	if err != nil {
		return err
	}
	switch sds := subscribed.(type) {
	case nil:
	case *ua.TargetVariablesDataType:
		for i, t := range sds.TargetVariables {
			if t == nil || t.TargetNodeID == nil {
				return configErr(path, "TargetVariables[%d]: no TargetNodeId", i)
			}
			if t.AttributeID == 0 {
				return configErr(path, "TargetVariables[%d]: AttributeId is 0 (use ua.AttributeIDValue)", i)
			}
			for _, rng := range []string{t.ReceiverIndexRange, t.WriteIndexRange} {
				if rng == "" {
					continue
				}
				if _, err := ua.ParseNumericRanges(rng); err != nil {
					return configErr(path, "TargetVariables[%d]: index range %q: %v", i, rng, err)
				}
			}
			if !hasFieldID(t.DataSetFieldID) && nfields >= 0 && i >= nfields {
				return configErr(path, "TargetVariables[%d] has no DataSetFieldId and the DataSet has only %d fields", i, nfields)
			}
		}
	case *ua.SubscribedDataSetMirrorDataType:
		if strings.TrimSpace(sds.ParentNodeName) == "" {
			return configErr(path, "SubscribedDataSetMirror without ParentNodeName")
		}
	default:
		// "The StandaloneSubscribedDataSetDataType subtype shall not be used
		// in this structure field" (Part 14 §6.2.9.13.1 Table 59), and the
		// runtime has no StandaloneSubscribedDataSets to refer to.
		return notSupported(path+": SubscribedDataSet", r.SubscribedDataSet, "is not supported")
	}
	return nil
}

// hasFieldID reports whether a DataSetFieldId is set (not the null GUID).
func hasFieldID(g *ua.GUID) bool {
	if g == nil {
		return false
	}
	if g.Data1 != 0 || g.Data2 != 0 || g.Data3 != 0 {
		return true
	}
	for _, b := range g.Data4 {
		if b != 0 {
			return true
		}
	}
	return false
}

func sameGUID(a, b *ua.GUID) bool {
	if a == nil || b == nil {
		return false
	}
	if a.Data1 != b.Data1 || a.Data2 != b.Data2 || a.Data3 != b.Data3 || len(a.Data4) != len(b.Data4) {
		return false
	}
	for i := range a.Data4 {
		if a.Data4[i] != b.Data4[i] {
			return false
		}
	}
	return true
}

// versionTime returns the current time as a VersionTime: the seconds since
// 2000-01-01 UTC (Part 14 §6.2.3.2.3).
func versionTime(now time.Time) uint32 {
	epoch := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	s := now.Sub(epoch) / time.Second
	if s <= 0 {
		return 1
	}
	return uint32(min(s, math.MaxUint32))
}
