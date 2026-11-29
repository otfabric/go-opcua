// SPDX-License-Identifier: MIT

package fxcm

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
)

// commFixture is a configuration with one writer and one reader, with
// their ids set, and the communication an AC with exactly that
// configuration shows (Part 14 §9.1.4 to §9.1.8).
func commFixture() (*ua.PubSubConfiguration2DataType, *uafx.PubSubCommunicationLinkConfiguration, *commActual) {
	pds := pubsub.PublishedDataItems("PDS", pubsub.Var("x", ua.NewNumericNodeID(1, 10), ua.TypeIDDouble))
	w := pubsub.DataSetWriter("W", 7, "PDS")
	w.KeyFrameCount = 2
	wg := pubsub.WriterGroup("G", 5, 10*time.Millisecond, w)
	wg.KeepAliveTime = 100
	wg.Priority = 3
	md := pubsub.MetaData("m", pubsub.Field{Name: "x", Type: ua.TypeIDDouble})
	pub := ua.MustVariant(uint16(42))
	r := pubsub.SetTargetVariables(pubsub.DataSetReader("R", pub, 5, 7, md), pubsub.Target(ua.NewNumericNodeID(1, 11)))
	r.MessageReceiveTimeout = 50
	wg.MaxNetworkMessageSize = 1400
	wconn := pubsub.AttachWriterGroups(pubsub.UDPConnection("Pub", "opc.udp://127.0.0.1:4840", pub), wg)
	rconn := pubsub.AttachReaderGroups(pubsub.UDPConnection("Sub", "opc.udp://127.0.0.1:4841", nil), pubsub.ReaderGroup("RG", r))
	cfg := &ua.PubSubConfiguration2DataType{
		PublishedDataSets: []*ua.PublishedDataSetDataType{pds},
		Connections:       []*ua.PubSubConnectionDataType{wconn, rconn},
	}
	l := &uafx.PubSubCommunicationLinkConfiguration{
		DataSetWriterRef: &ua.PubSubConfigurationRefDataType{},
		DataSetReaderRef: &ua.PubSubConfigurationRefDataType{ConnectionIndex: 1},
	}
	v := ua.MustVariant
	// 0:NotPersisted as fillNotPersisted sets it for an endpoint that is not
	// persistent.
	props := func() *ua.Variant {
		return v([]*ua.ExtensionObject{ua.NewExtensionObject(&ua.KeyValuePair{Key: &ua.QualifiedName{Name: "NotPersisted"}, Value: v(true)})})
	}
	conn := func(c *ua.PubSubConnectionDataType) map[string]*ua.Variant {
		return map[string]*ua.Variant{
			"PublisherId":              c.PublisherID,
			"TransportProfileUri":      v(c.TransportProfileURI),
			"Address/Url":              v(c.Address.Value.(*ua.NetworkAddressURLDataType).URL),
			"Address/NetworkInterface": v(""),
			"ConnectionProperties":     v([]*ua.ExtensionObject{}),
		}
	}
	c := &commActual{
		writer: map[string]*ua.Variant{
			"DataSetWriterId":         v(w.DataSetWriterID),
			"DataSetFieldContentMask": v(uint32(w.DataSetFieldContentMask)),
			"KeyFrameCount":           v(w.KeyFrameCount),
			"DataSetWriterProperties": props(),
		},
		group: map[string]*ua.Variant{
			"WriterGroupId":                             v(wg.WriterGroupID),
			"PublishingInterval":                        v(wg.PublishingInterval),
			"KeepAliveTime":                             v(wg.KeepAliveTime),
			"Priority":                                  v(wg.Priority),
			"HeaderLayoutUri":                           v(wg.HeaderLayoutURI),
			"SecurityMode":                              v(int32(wg.SecurityMode)),
			"SecurityGroupId":                           v(wg.SecurityGroupID),
			"MaxNetworkMessageSize":                     v(wg.MaxNetworkMessageSize),
			"MessageSettings/GroupVersion":              v(uint32(77)),
			"MessageSettings/DataSetOrdering":           v(int32(0)),
			"MessageSettings/NetworkMessageContentMask": v(uint32(wg.MessageSettings.Value.(*ua.UADPWriterGroupMessageDataType).NetworkMessageContentMask)),
			"MessageSettings/SamplingOffset":            v(float64(0)),
			"GroupProperties":                           v([]*ua.ExtensionObject{}),
			"LocaleIds":                                 v([]string{}),
		},
		wconn:     conn(wconn),
		published: pds.DataSetSource.Value.(*ua.PublishedDataItemsDataType).PublishedData,
		reader: map[string]*ua.Variant{
			"PublisherId":             r.PublisherID,
			"WriterGroupId":           v(r.WriterGroupID),
			"DataSetWriterId":         v(r.DataSetWriterID),
			"DataSetFieldContentMask": v(uint32(r.DataSetFieldContentMask)),
			"MessageReceiveTimeout":   v(r.MessageReceiveTimeout),
			"KeyFrameCount":           v(r.KeyFrameCount),
			"HeaderLayoutUri":         v(r.HeaderLayoutURI),
			"SecurityMode":            v(int32(r.SecurityMode)),
			"SecurityGroupId":         v(r.SecurityGroupID),
			"DataSetMetaData":         v(ua.NewExtensionObject(md)),
			"DataSetReaderProperties": props(),
		},
		rgroup: map[string]*ua.Variant{
			"SecurityMode":          v(int32(ua.MessageSecurityModeNone)),
			"SecurityGroupId":       v(""),
			"MaxNetworkMessageSize": v(uint32(0)),
			"GroupProperties":       v([]*ua.ExtensionObject{}),
		},
		rconn:   conn(rconn),
		targets: r.SubscribedDataSet.Value.(*ua.TargetVariablesDataType).TargetVariables,
	}
	return cfg, l, c
}

// TestSameComm: adoption compares every property of the writer, reader,
// groups and connections of an endpoint with its configuration (design
// §6.6, C3-D6); one that differs refuses the endpoint and says which.
func TestSameComm(t *testing.T) {
	t.Parallel()
	cfg, l, c := commFixture()
	ok, why := sameCommAt(cfg, l, false, c)
	assert.True(t, ok, why)
	ok, _ = sameCommAt(nil, l, false, c)
	assert.True(t, ok, "no configuration: nothing to compare")

	v := ua.MustVariant
	for _, tc := range []struct {
		el, prop string
		val      *ua.Variant
		want     string
	}{
		{"writer", "DataSetWriterId", v(uint16(8)), "its DataSetWriterId"},
		{"writer", "DataSetFieldContentMask", v(uint32(99)), "the DataSetFieldContentMask of its DataSetWriter"},
		{"writer", "KeyFrameCount", v(uint32(9)), "the KeyFrameCount of its DataSetWriter"},
		{"group", "WriterGroupId", v(uint16(6)), "its WriterGroupId"},
		{"group", "PublishingInterval", v(float64(11)), "the PublishingInterval of its WriterGroup"},
		{"group", "KeepAliveTime", v(float64(1)), "the KeepAliveTime of its WriterGroup"},
		{"group", "Priority", v(uint8(4)), "the Priority of its WriterGroup"},
		{"group", "HeaderLayoutUri", v("urn:other"), "the HeaderLayoutUri of its WriterGroup"},
		{"group", "SecurityMode", v(int32(3)), "the SecurityMode of its WriterGroup"},
		{"group", "SecurityGroupId", v("sg"), "the SecurityGroupId of its WriterGroup"},
		{"wconn", "PublisherId", v(uint16(43)), "the PublisherId of its PubSubConnection"},
		{"wconn", "Address/Url", v("opc.udp://127.0.0.1:1"), "the transport of its PubSubConnection"},
		{"reader", "PublisherId", v(uint16(43)), "the PublisherId of its DataSetReader"},
		{"reader", "WriterGroupId", v(uint16(6)), "the WriterGroupId of its DataSetReader"},
		{"reader", "DataSetWriterId", v(uint16(8)), "the DataSetWriterId of its DataSetReader"},
		{"reader", "DataSetFieldContentMask", v(uint32(99)), "the DataSetFieldContentMask of its DataSetReader"},
		{"reader", "MessageReceiveTimeout", v(float64(1)), "the MessageReceiveTimeout of its DataSetReader"},
		{"reader", "KeyFrameCount", v(uint32(9)), "the KeyFrameCount of its DataSetReader"},
		{"reader", "HeaderLayoutUri", v("urn:other"), "the HeaderLayoutUri of its DataSetReader"},
		{"reader", "SecurityMode", v(int32(3)), "the SecurityMode of its DataSetReader"},
		{"reader", "SecurityGroupId", v("sg"), "the SecurityGroupId of its DataSetReader"},
		{"rconn", "TransportProfileUri", v("urn:other"), "the transport of the PubSubConnection of its DataSetReader"},
		{"rconn", "Address/NetworkInterface", v("eth1"), "the transport of the PubSubConnection of its DataSetReader"},
		{"group", "MaxNetworkMessageSize", v(uint32(9)), "the MaxNetworkMessageSize of its WriterGroup"},
		{"group", "MessageSettings/DataSetOrdering", v(int32(1)), "the DataSetOrdering of its WriterGroup"},
		{"group", "MessageSettings/NetworkMessageContentMask", v(uint32(1)), "the NetworkMessageContentMask of its WriterGroup"},
		{"group", "MessageSettings/SamplingOffset", v(float64(1)), "the SamplingOffset of its WriterGroup"},
		{"reader", "DataSetMetaData", v(ua.NewExtensionObject(&ua.DataSetMetaDataType{})), "the DataSetMetaData of its DataSetReader"},
		{"rgroup", "SecurityMode", v(int32(3)), "the SecurityMode of its ReaderGroup"},
		{"rgroup", "SecurityGroupId", v("sg"), "the SecurityGroupId of its ReaderGroup"},
		{"rgroup", "MaxNetworkMessageSize", v(uint32(9)), "the MaxNetworkMessageSize of its ReaderGroup"},
	} {
		cfg, l, c := commFixture()
		m := map[string]map[string]*ua.Variant{"writer": c.writer, "group": c.group, "wconn": c.wconn, "reader": c.reader, "rgroup": c.rgroup, "rconn": c.rconn}[tc.el]
		m[tc.prop] = tc.val
		ok, why := sameCommAt(cfg, l, false, c)
		assert.False(t, ok, "%s %s", tc.el, tc.prop)
		assert.Equal(t, tc.want, why, "%s %s", tc.el, tc.prop)
	}

	t.Run("properties the configuration has not", func(t *testing.T) {
		kv := func(ns uint16, key string, val any) *ua.ExtensionObject {
			return ua.NewExtensionObject(&ua.KeyValuePair{Key: &ua.QualifiedName{NamespaceIndex: ns, Name: key}, Value: v(val)})
		}
		for _, tc := range []struct {
			el, prop string
			want     string
		}{
			{"group", "GroupProperties", "the GroupProperties of its WriterGroup"},
			{"wconn", "ConnectionProperties", "the ConnectionProperties of its PubSubConnection"},
			{"rgroup", "GroupProperties", "the GroupProperties of its ReaderGroup"},
			{"rconn", "ConnectionProperties", "the ConnectionProperties of the PubSubConnection of its DataSetReader"},
		} {
			for name, hv := range map[string]struct {
				have *ua.Variant
				ok   bool
			}{
				"null":                    {v(nil), true},
				"NotPersisted FALSE":      {v([]*ua.ExtensionObject{kv(0, "NotPersisted", false)}), true},
				"NotPersisted TRUE":       {v([]*ua.ExtensionObject{kv(0, "NotPersisted", true)}), false},
				"NotPersisted no value":   {v([]*ua.ExtensionObject{kv(0, "NotPersisted", nil)}), false},
				"NotPersisted of another": {v([]*ua.ExtensionObject{kv(1, "NotPersisted", false)}), false},
				"another property":        {v([]*ua.ExtensionObject{kv(0, "NotPersisted", false), kv(2, "a", int32(1))}), false},
				"no key":                  {v([]*ua.ExtensionObject{ua.NewExtensionObject(&ua.KeyValuePair{})}), false},
				"a null element":          {v([]*ua.ExtensionObject{nil}), false},
				"no structures":           {v("a"), false},
			} {
				cfg, l, c := commFixture()
				m := map[string]map[string]*ua.Variant{"group": c.group, "wconn": c.wconn, "rgroup": c.rgroup, "rconn": c.rconn}[tc.el]
				m[tc.prop] = hv.have
				ok, why := sameCommAt(cfg, l, false, c)
				assert.Equal(t, hv.ok, ok, "%s: %s: %s", tc.want, name, why)
				if !hv.ok {
					assert.Equal(t, tc.want, why, name)
				}
			}
		}
		cfg, l, c := commFixture()
		c.group["LocaleIds"] = v(nil)
		ok, why := sameCommAt(cfg, l, false, c)
		assert.True(t, ok, why)
		for _, bad := range []*ua.Variant{v([]string{"en"}), v("en")} {
			c.group["LocaleIds"] = bad
			_, why := sameCommAt(cfg, l, false, c)
			assert.Equal(t, "the LocaleIds of its WriterGroup", why)
		}
	})
	t.Run("GroupVersion set by the configuration", func(t *testing.T) {
		cfg, l, c := commFixture()
		_, g, _ := writerAt(cfg, l.DataSetWriterRef)
		g.MessageSettings.Value.(*ua.UADPWriterGroupMessageDataType).GroupVersion = 78
		_, why := sameCommAt(cfg, l, false, c)
		assert.Equal(t, "the GroupVersion of its WriterGroup", why)
	})
	t.Run("DataSetMetaData fields", func(t *testing.T) {
		cfg, l, c := commFixture()
		md := *readerAt(cfg, l.DataSetReaderRef).DataSetMetaData
		f := *md.Fields[0]
		f.BuiltInType++
		md.Fields = []*ua.FieldMetaData{&f}
		c.reader["DataSetMetaData"] = v(ua.NewExtensionObject(&md))
		_, why := sameCommAt(cfg, l, false, c)
		assert.Equal(t, "the DataSetMetaData of its DataSetReader", why)
		md.Fields = []*ua.FieldMetaData{nil}
		_, why = sameCommAt(cfg, l, false, c)
		assert.Equal(t, "the DataSetMetaData of its DataSetReader", why, "nil field")
		assert.True(t, sameMetaData(nil, nil), "neither has fields")
	})
	t.Run("settings adoption cannot compare", func(t *testing.T) {
		eo := ua.NewExtensionObject(&ua.BrokerWriterGroupTransportDataType{QueueName: "q"})
		unknown := &ua.ExtensionObject{TypeID: ua.NewNumericExpandedNodeID(0, 64711), EncodingMask: ua.ExtensionObjectBinary, RawBody: []byte{1}}
		kv := []*ua.KeyValuePair{{Key: &ua.QualifiedName{Name: "k"}, Value: v(int32(1))}}
		for _, tc := range []struct {
			name   string
			change func(cfg *ua.PubSubConfiguration2DataType)
			want   string
		}{
			{"connection properties", func(cfg *ua.PubSubConfiguration2DataType) { cfg.Connections[0].ConnectionProperties = kv }, "its PubSubConnection has ConnectionProperties"},
			{"connection transport", func(cfg *ua.PubSubConfiguration2DataType) { cfg.Connections[1].TransportSettings = eo }, "its PubSubConnection has TransportSettings"},
			{"no address", func(cfg *ua.PubSubConfiguration2DataType) { cfg.Connections[0].Address = nil }, "its PubSubConnection has no Address"},
			{"another address", func(cfg *ua.PubSubConfiguration2DataType) {
				cfg.Connections[0].Address = ua.NewExtensionObject(&ua.NetworkAddressDataType{})
			}, "its PubSubConnection has an Address that is not a NetworkAddressUrl"},
			{"JSON group", func(cfg *ua.PubSubConfiguration2DataType) {
				cfg.Connections[0].WriterGroups[0].MessageSettings = ua.NewExtensionObject(&ua.JSONWriterGroupMessageDataType{})
			}, "its WriterGroup has no UADP MessageSettings"},
			{"publishing offset", func(cfg *ua.PubSubConfiguration2DataType) {
				cfg.Connections[0].WriterGroups[0].MessageSettings.Value.(*ua.UADPWriterGroupMessageDataType).PublishingOffset = []float64{1}
			}, "its WriterGroup has a PublishingOffset"},
			{"group transport", func(cfg *ua.PubSubConfiguration2DataType) { cfg.Connections[0].WriterGroups[0].TransportSettings = eo }, "its WriterGroup has TransportSettings"},
			{"connection transport, unknown", func(cfg *ua.PubSubConfiguration2DataType) { cfg.Connections[1].TransportSettings = unknown }, "its PubSubConnection has TransportSettings"},
			{"group transport, unknown", func(cfg *ua.PubSubConfiguration2DataType) {
				cfg.Connections[0].WriterGroups[0].TransportSettings = unknown
			}, "its WriterGroup has TransportSettings"},
			{"reader group transport, unknown", func(cfg *ua.PubSubConfiguration2DataType) {
				cfg.Connections[1].ReaderGroups[0].TransportSettings = unknown
			}, "its ReaderGroup has TransportSettings or MessageSettings"},
			{"group properties", func(cfg *ua.PubSubConfiguration2DataType) { cfg.Connections[0].WriterGroups[0].GroupProperties = kv }, "its WriterGroup has GroupProperties or LocaleIds"},
			{"writer transport", func(cfg *ua.PubSubConfiguration2DataType) {
				cfg.Connections[0].WriterGroups[0].DataSetWriters[0].TransportSettings = eo
			}, "its DataSetWriter has TransportSettings or MessageSettings"},
			{"reader group transport", func(cfg *ua.PubSubConfiguration2DataType) { cfg.Connections[1].ReaderGroups[0].MessageSettings = eo }, "its ReaderGroup has TransportSettings or MessageSettings"},
			{"reader group properties", func(cfg *ua.PubSubConfiguration2DataType) { cfg.Connections[1].ReaderGroups[0].GroupProperties = kv }, "its ReaderGroup has GroupProperties"},
			{"reader transport", func(cfg *ua.PubSubConfiguration2DataType) {
				cfg.Connections[1].ReaderGroups[0].DataSetReaders[0].TransportSettings = eo
			}, "its DataSetReader has TransportSettings or MessageSettings"},
		} {
			cfg, l, c := commFixture()
			tc.change(cfg)
			ok, why := sameCommAt(cfg, l, false, c)
			assert.False(t, ok, tc.name)
			assert.Equal(t, tc.want, why, tc.name)
		}
	})
	t.Run("properties", func(t *testing.T) {
		kv := func(ns uint16, key string, val any) *ua.KeyValuePair {
			return &ua.KeyValuePair{Key: &ua.QualifiedName{NamespaceIndex: ns, Name: key}, Value: v(val)}
		}
		eos := func(kvs ...*ua.KeyValuePair) *ua.Variant {
			out := []*ua.ExtensionObject{}
			for _, p := range kvs {
				out = append(out, ua.NewExtensionObject(p))
			}
			return v(out)
		}
		a, b := kv(2, "a", int32(1)), kv(0, "b", "x")
		np := func(val bool) *ua.KeyValuePair { return kv(0, "NotPersisted", val) }
		type kvs = []*ua.KeyValuePair
		for what, el := range map[string]func(cfg *ua.PubSubConfiguration2DataType, c *commActual) (*kvs, map[string]*ua.Variant){
			"DataSetWriter": func(cfg *ua.PubSubConfiguration2DataType, c *commActual) (*kvs, map[string]*ua.Variant) {
				return &cfg.Connections[0].WriterGroups[0].DataSetWriters[0].DataSetWriterProperties, c.writer
			},
			"DataSetReader": func(cfg *ua.PubSubConfiguration2DataType, c *commActual) (*kvs, map[string]*ua.Variant) {
				return &cfg.Connections[1].ReaderGroups[0].DataSetReaders[0].DataSetReaderProperties, c.reader
			},
		} {
			for _, tc := range []struct {
				name       string
				want       kvs
				have       *ua.Variant
				persistent bool
				ok         bool
			}{
				{"the same", kvs{a, b}, eos(a, b, np(true)), false, true},
				{"persistent", kvs{a}, eos(a, np(false)), true, true},
				{"NotPersisted in the configuration", kvs{np(true), a}, eos(np(true), a), false, true},
				{"NotPersisted of the other kind", nil, eos(np(false)), false, false},
				{"another value", kvs{a}, eos(kv(2, "a", int32(2)), np(true)), false, false},
				{"another type of value", kvs{a}, eos(kv(2, "a", uint32(1)), np(true)), false, false},
				{"another namespace", kvs{a}, eos(kv(1, "a", int32(1)), np(true)), false, false},
				{"another order", kvs{a, b}, eos(b, a, np(true)), false, false},
				{"one the configuration lacks", kvs{a}, eos(a, b, np(true)), false, false},
				{"one is missing", kvs{a, b}, eos(a, np(true)), false, false},
				{"a value that is not shown", kvs{kv(0, "password", "x")}, eos(kv(0, "password", nil), np(true)), false, false},
				{"no value", kvs{kv(0, "password", nil)}, eos(kv(0, "password", nil), np(true)), false, false},
				{"a null element", kvs{nil}, eos(nil, np(true)), false, false},
				{"none", nil, eos(), false, false},
				{"not an array of structures", nil, v("a"), false, false},
			} {
				cfg, l, c := commFixture()
				c.writer["DataSetWriterProperties"], c.reader["DataSetReaderProperties"] = eos(np(!tc.persistent)), eos(np(!tc.persistent))
				props, m := el(cfg, c)
				*props, m[what+"Properties"] = tc.want, tc.have
				ok, why := sameCommAt(cfg, l, tc.persistent, c)
				assert.Equal(t, tc.ok, ok, "%s: %s: %s", what, tc.name, why)
				if !tc.ok {
					assert.Equal(t, "the "+what+"Properties of its "+what, why, tc.name)
				}
			}
		}
		assert.True(t, sameShownProperties(nil, nil), "no Property is the empty array")
		assert.True(t, sameShownProperties(v(nil), nil))
	})
	t.Run("SecurityKeyServices", func(t *testing.T) {
		svc := func(uri string) *ua.EndpointDescription {
			return &ua.EndpointDescription{Server: &ua.ApplicationDescription{ApplicationURI: uri, DiscoveryURLs: []string{"opc.tcp://sks:4840"}},
				SecurityMode: ua.MessageSecurityModeSignAndEncrypt}
		}
		eos := func(uris ...string) *ua.Variant {
			out := []*ua.ExtensionObject{}
			for _, u := range uris {
				out = append(out, ua.NewExtensionObject(svc(u)))
			}
			return v(out)
		}
		for what, el := range map[string]func(cfg *ua.PubSubConfiguration2DataType, c *commActual) (*[]*ua.EndpointDescription, map[string]*ua.Variant){
			"WriterGroup": func(cfg *ua.PubSubConfiguration2DataType, c *commActual) (*[]*ua.EndpointDescription, map[string]*ua.Variant) {
				return &cfg.Connections[0].WriterGroups[0].SecurityKeyServices, c.group
			},
			"ReaderGroup": func(cfg *ua.PubSubConfiguration2DataType, c *commActual) (*[]*ua.EndpointDescription, map[string]*ua.Variant) {
				return &cfg.Connections[1].ReaderGroups[0].SecurityKeyServices, c.rgroup
			},
			"DataSetReader": func(cfg *ua.PubSubConfiguration2DataType, c *commActual) (*[]*ua.EndpointDescription, map[string]*ua.Variant) {
				return &cfg.Connections[1].ReaderGroups[0].DataSetReaders[0].SecurityKeyServices, c.reader
			},
		} {
			for _, tc := range []struct {
				name string
				want []*ua.EndpointDescription
				have *ua.Variant
				ok   bool
			}{
				{"the same", []*ua.EndpointDescription{svc("a"), svc("b")}, eos("a", "b"), true},
				{"none and an empty array", nil, eos(), true},
				{"none and a null array", nil, v(nil), true},
				{"none and no Property", nil, nil, true},
				{"another one", []*ua.EndpointDescription{svc("a")}, eos("b"), false},
				{"another order", []*ua.EndpointDescription{svc("a"), svc("b")}, eos("b", "a"), false},
				{"one more", []*ua.EndpointDescription{svc("a")}, eos("a", "b"), false},
				{"one the configuration lacks", nil, eos("a"), false},
				{"no Property", []*ua.EndpointDescription{svc("a")}, nil, false},
				{"a null element", []*ua.EndpointDescription{nil}, v([]*ua.ExtensionObject{ua.NewExtensionObject(nil)}), false},
				{"another type", []*ua.EndpointDescription{svc("a")}, v([]*ua.ExtensionObject{ua.NewExtensionObject(&ua.Argument{})}), false},
				{"not an array of structures", nil, v("a"), false},
			} {
				cfg, l, c := commFixture()
				services, props := el(cfg, c)
				*services = tc.want
				delete(props, "SecurityKeyServices")
				if tc.have != nil {
					props["SecurityKeyServices"] = tc.have
				}
				ok, why := sameCommAt(cfg, l, false, c)
				assert.Equal(t, tc.ok, ok, "%s: %s", what, tc.name)
				if !tc.ok {
					assert.Equal(t, "the SecurityKeyServices of its "+what, why, tc.name)
				}
			}
		}
		_, _, c := commFixture()
		c.group["SecurityGroupId"] = v("G")
		assert.True(t, c.securedWith(map[string]bool{"G": true}))
		assert.False(t, c.securedWith(map[string]bool{"H": true}))
		assert.False(t, c.securedWith(nil))
	})
	t.Run("objects of unknown types are not absent", func(t *testing.T) {
		vendor := ua.NewNumericExpandedNodeID(0, 64711)
		for name, eo := range map[string]*ua.ExtensionObject{
			"body":                {TypeID: vendor, EncodingMask: ua.ExtensionObjectBinary, RawBody: []byte{1}},
			"no body":             {TypeID: vendor},
			"known type, no body": {TypeID: ua.ExtensionObjectTypeID(&ua.TargetVariablesDataType{})},
		} {
			for want, change := range map[string]func(cfg *ua.PubSubConfiguration2DataType){
				"its WriterGroup has no UADP MessageSettings": func(cfg *ua.PubSubConfiguration2DataType) {
					cfg.Connections[0].WriterGroups[0].MessageSettings = eo
				},
				"its DataSetWriter has TransportSettings or MessageSettings": func(cfg *ua.PubSubConfiguration2DataType) {
					cfg.Connections[0].WriterGroups[0].DataSetWriters[0].MessageSettings = eo
				},
				"its ReaderGroup has TransportSettings or MessageSettings": func(cfg *ua.PubSubConfiguration2DataType) {
					cfg.Connections[1].ReaderGroups[0].MessageSettings = eo
				},
				"its DataSetReader has TransportSettings or MessageSettings": func(cfg *ua.PubSubConfiguration2DataType) {
					cfg.Connections[1].ReaderGroups[0].DataSetReaders[0].MessageSettings = eo
				},
				"its DataSetReader has a SubscribedDataSet that is not TargetVariables": func(cfg *ua.PubSubConfiguration2DataType) {
					cfg.Connections[1].ReaderGroups[0].DataSetReaders[0].SubscribedDataSet = eo
				},
				"its PubSubConnection has an Address that is not a NetworkAddressUrl": func(cfg *ua.PubSubConfiguration2DataType) {
					cfg.Connections[1].Address = eo
				},
			} {
				cfg, l, c := commFixture()
				// Nothing to compare: a reader without targets.
				if strings.Contains(want, "SubscribedDataSet") {
					c.targets = nil
				}
				change(cfg)
				ok, why := sameCommAt(cfg, l, false, c)
				assert.False(t, ok, name)
				assert.Equal(t, want, why, name)
			}
		}
		cfg, l, c := commFixture()
		cfg.Connections[0].WriterGroups[0].MessageSettings = nil
		_, why := sameCommAt(cfg, l, false, c)
		assert.Equal(t, "its WriterGroup has no UADP MessageSettings", why)
		// Null ones are.
		cfg, l, c = commFixture()
		null := ua.NewExtensionObject(nil)
		cfg.Connections[0].WriterGroups[0].DataSetWriters[0].MessageSettings = null
		cfg.Connections[1].ReaderGroups[0].MessageSettings = null
		cfg.Connections[1].ReaderGroups[0].DataSetReaders[0].MessageSettings = null
		ok, why := sameCommAt(cfg, l, false, c)
		assert.True(t, ok, why)
		cfg.Connections[1].ReaderGroups[0].DataSetReaders[0].SubscribedDataSet = null
		c.targets = nil
		ok, why = sameCommAt(cfg, l, false, c)
		assert.True(t, ok, why)
	})
	t.Run("absent properties", func(t *testing.T) {
		// An optional Property the AC does not have is no value: an
		// empty string is not compared, anything else differs.
		cfg, l, c := commFixture()
		delete(c.group, "HeaderLayoutUri")
		delete(c.rgroup, "SecurityGroupId")
		delete(c.reader, "SecurityGroupId")
		ok, why := sameCommAt(cfg, l, false, c)
		assert.True(t, ok, why)
		delete(c.writer, "KeyFrameCount")
		_, why = sameCommAt(cfg, l, false, c)
		assert.Equal(t, "the KeyFrameCount of its DataSetWriter", why)
		cfg, l, c = commFixture()
		delete(c.reader, "PublisherId")
		_, why = sameCommAt(cfg, l, false, c)
		assert.Equal(t, "the PublisherId of its DataSetReader", why)
	})
	t.Run("published", func(t *testing.T) {
		cfg, l, c := commFixture()
		c.published = nil
		_, why := sameCommAt(cfg, l, false, c)
		assert.Equal(t, "the PublishedData of its PublishedDataSet", why)
		assert.False(t, samePublished(cfg, "other", c.published), "no such PublishedDataSet")
	})
	t.Run("targets", func(t *testing.T) {
		cfg, l, c := commFixture()
		tv := *c.targets[0]
		tv.AttributeID = ua.AttributeIDDescription
		c.targets = []*ua.FieldTargetDataType{&tv}
		_, why := sameCommAt(cfg, l, false, c)
		assert.Equal(t, "the TargetVariables of its DataSetReader", why)
		c.targets = nil
		_, why = sameCommAt(cfg, l, false, c)
		assert.Equal(t, "the TargetVariables of its DataSetReader", why, "missing")
		c.targets = []*ua.FieldTargetDataType{nil}
		_, why = sameCommAt(cfg, l, false, c)
		assert.Equal(t, "the TargetVariables of its DataSetReader", why, "nil")
	})
	t.Run("no element in the configuration", func(t *testing.T) {
		cfg, l, c := commFixture()
		l.DataSetWriterRef = &ua.PubSubConfigurationRefDataType{GroupIndex: 9}
		_, why := sameCommAt(cfg, l, false, c)
		assert.Equal(t, "the configuration has no DataSetWriter for it", why)
		cfg, l, c = commFixture()
		l.DataSetReaderRef = &ua.PubSubConfigurationRefDataType{ConnectionIndex: 1, ElementIndex: 9}
		_, why = sameCommAt(cfg, l, false, c)
		assert.Equal(t, "the configuration has no DataSetReader for it", why)
	})
	t.Run("allocated ids are not compared with the configuration", func(t *testing.T) {
		cfg, l, c := commFixture()
		_, g, w := writerAt(cfg, l.DataSetWriterRef)
		w.DataSetWriterID, g.WriterGroupID = 0, 0
		cfg.Connections[0].PublisherID = nil
		c.writer["DataSetWriterId"], c.group["WriterGroupId"], c.wconn["PublisherId"] = v(uint16(100)), v(uint16(101)), v(uint16(102))
		ok, why := sameCommAt(cfg, l, false, c)
		assert.True(t, ok, why)
	})
}

func TestSameScalars(t *testing.T) {
	t.Parallel()
	v := ua.MustVariant
	assert.True(t, sameGUID(nil, &ua.GUID{}), "absent is null")
	g := ua.NewGUID("72962B91-FA75-4AE6-8D28-B404DC7DAF63")
	assert.False(t, sameGUID(nil, g))
	assert.True(t, sameGUID(g, ua.NewGUID("72962B91-FA75-4AE6-8D28-B404DC7DAF63")))
	assert.False(t, sameGUID(g, ua.NewGUID("72962B91-FA75-4AE6-8D28-B404DC7DAF64")))
	assert.False(t, sameU16(v(uint32(1)), 1), "another type")
	assert.True(t, sameStr(nil, ""), "absent is empty")
	assert.False(t, sameStr(v(int32(1)), "1"))
	assert.False(t, sameConn(nil, nil))
}
