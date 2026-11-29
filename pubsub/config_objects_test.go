// SPDX-License-Identifier: MIT

package pubsub

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/pubsub/transport"
	"github.com/otfabric/go-opcua/ua"
)

// configObject is a place of a configuration with an ExtensionObject other
// than TransportSettings.
type configObject struct {
	path string
	set  func(cfg *ua.PubSubConfigurationDataType, eo *ua.ExtensionObject)
	// required: the configuration is refused without.
	required bool
	// ok are the structures it takes.
	ok []any
}

func inConnection(set func(c *ua.PubSubConnectionDataType, eo *ua.ExtensionObject)) func(*ua.PubSubConfigurationDataType, *ua.ExtensionObject) {
	return func(cfg *ua.PubSubConfigurationDataType, eo *ua.ExtensionObject) { set(cfg.Connections[0], eo) }
}

// uadpSettings is the UADP MessageSettings of a WriterGroup.
func uadpSettings() *ua.UADPWriterGroupMessageDataType {
	return &ua.UADPWriterGroupMessageDataType{NetworkMessageContentMask: DefaultUADPNetworkMessageContentMask}
}

var configObjects = map[string]configObject{
	"MessageSettings of a writer group": {
		path: `connection "c": writer group "wg": MessageSettings`,
		set: inConnection(func(c *ua.PubSubConnectionDataType, eo *ua.ExtensionObject) {
			c.WriterGroups[0].MessageSettings = eo
		}),
		ok: []any{uadpSettings()},
	},
	"MessageSettings of a writer": {
		path: `connection "c": writer group "wg": writer "w": MessageSettings`,
		set: inConnection(func(c *ua.PubSubConnectionDataType, eo *ua.ExtensionObject) {
			c.WriterGroups[0].DataSetWriters[0].MessageSettings = eo
		}),
		ok: []any{&ua.UADPDataSetWriterMessageDataType{}},
	},
	"MessageSettings of a reader group": {
		path: `connection "c": reader group "rg": MessageSettings`,
		set: inConnection(func(c *ua.PubSubConnectionDataType, eo *ua.ExtensionObject) {
			c.ReaderGroups[0].MessageSettings = eo
		}),
	},
	"MessageSettings of a reader": {
		path: `connection "c": reader group "rg": reader "r": MessageSettings`,
		set: inConnection(func(c *ua.PubSubConnectionDataType, eo *ua.ExtensionObject) {
			c.ReaderGroups[0].DataSetReaders[0].MessageSettings = eo
		}),
		ok: []any{&ua.UADPDataSetReaderMessageDataType{}},
	},
	"SubscribedDataSet": {
		path: `connection "c": reader group "rg": reader "r": SubscribedDataSet`,
		set: inConnection(func(c *ua.PubSubConnectionDataType, eo *ua.ExtensionObject) {
			c.ReaderGroups[0].DataSetReaders[0].SubscribedDataSet = eo
		}),
		ok: []any{
			&ua.TargetVariablesDataType{TargetVariables: []*ua.FieldTargetDataType{{TargetNodeID: nodeA, AttributeID: ua.AttributeIDValue}}},
			&ua.SubscribedDataSetMirrorDataType{ParentNodeName: "Mirror"},
		},
	},
	"DataSetSource": {
		path: `published data set "pds": DataSetSource`,
		set: func(cfg *ua.PubSubConfigurationDataType, eo *ua.ExtensionObject) {
			cfg.PublishedDataSets[0].DataSetSource = eo
		},
		ok: []any{&ua.PublishedDataItemsDataType{}},
	},
	"Address": {
		path:     `connection "c": Address`,
		set:      inConnection(func(c *ua.PubSubConnectionDataType, eo *ua.ExtensionObject) { c.Address = eo }),
		required: true,
		ok:       []any{&ua.NetworkAddressURLDataType{URL: "opc.udp://239.0.0.1:4840"}},
	},
	"DiscoveryAddress": {
		path: `connection "c": TransportSettings.DiscoveryAddress`,
		set: inConnection(func(c *ua.PubSubConnectionDataType, eo *ua.ExtensionObject) {
			c.TransportSettings = ua.NewExtensionObject(&ua.DatagramConnectionTransportDataType{DiscoveryAddress: eo})
		}),
		ok: []any{&ua.NetworkAddressURLDataType{URL: "opc.udp://239.0.0.2:4840"}, &ua.NetworkAddressURLDataType{}},
	},
	"Address of a writer group": {
		path: `connection "c": writer group "wg": TransportSettings.Address`,
		set: inConnection(func(c *ua.PubSubConnectionDataType, eo *ua.ExtensionObject) {
			c.WriterGroups[0].TransportSettings = ua.NewExtensionObject(&ua.DatagramWriterGroupTransport2DataType{Address: eo})
		}),
		ok: []any{&ua.NetworkAddressURLDataType{URL: "opc.udp://127.0.0.1:4840"}},
	},
	"Address of a reader": {
		path: `connection "c": reader group "rg": reader "r": TransportSettings.Address`,
		set: inConnection(func(c *ua.PubSubConnectionDataType, eo *ua.ExtensionObject) {
			c.ReaderGroups[0].DataSetReaders[0].TransportSettings = ua.NewExtensionObject(&ua.DatagramDataSetReaderTransportDataType{Address: eo})
		}),
		ok: []any{&ua.NetworkAddressURLDataType{URL: "opc.udp://239.0.0.1:4841"}},
	},
}

func objectsConfiguration() *ua.PubSubConfigurationDataType {
	return NewConfiguration([]*ua.PublishedDataSetDataType{{Name: "pds"}}, tsConnection(false))
}

// TestConfigObjectsRefused: an ExtensionObject of the configuration of an
// unknown type, with or without a body, of a known type without a body, with
// a body that is not decoded or of a type that does not belong there is
// refused, with its path and TypeId. It is never taken for none.
func TestConfigObjectsRefused(t *testing.T) {
	t.Parallel()
	for at, place := range configObjects {
		for name, tc := range refusedOnWire(t) {
			t.Run(at+", "+name, func(t *testing.T) {
				t.Parallel()
				cfg := objectsConfiguration()
				place.set(cfg, fromWire(t, tc.b))
				for what, err := range map[string]error{"Validate": Validate(cfg), "New": newErr(cfg)} {
					require.ErrorIs(t, err, ua.StatusBadConfigurationError, what)
					var ce *ConfigError
					require.ErrorAs(t, err, &ce, what)
					require.Equal(t, place.path, ce.Path, what)
					require.ErrorContains(t, err, "encoding TypeId "+tc.id, what)
				}
			})
		}
	}
}

// TestConfigObjectsAbsent: the objects that are absent or null are accepted,
// but for the Address of a connection, and so are the types that belong there.
func TestConfigObjectsAbsent(t *testing.T) {
	t.Parallel()
	for at, place := range configObjects {
		for name, eo := range map[string]*ua.ExtensionObject{
			"nil":              nil,
			"null":             ua.NewExtensionObject(nil),
			"null on the wire": fromWire(t, eoBytes(t, ua.NewTwoByteNodeID(0), 0, -2)),
		} {
			cfg := objectsConfiguration()
			place.set(cfg, eo)
			if err := Validate(cfg); place.required {
				require.ErrorContains(t, err, "Address must be a NetworkAddressUrlDataType with a Url", "%s, %s", at, name)
			} else {
				require.NoError(t, err, "%s, %s", at, name)
				require.NoError(t, newErr(cfg), "%s, %s", at, name)
			}
		}
		for _, v := range place.ok {
			b, err := ua.Encode(ua.NewExtensionObject(v))
			require.NoError(t, err)
			cfg := objectsConfiguration()
			place.set(cfg, fromWire(t, b))
			require.NoError(t, Validate(cfg), "%s, %T", at, v)
		}
	}
}

// TestConfigObjectsOfAnotherPlace: a standard structure is refused where the
// runtime has no use for it.
func TestConfigObjectsOfAnotherPlace(t *testing.T) {
	t.Parallel()
	for at, v := range map[string]any{
		"MessageSettings of a writer group": &ua.UADPDataSetWriterMessageDataType{},
		"MessageSettings of a writer":       uadpSettings(),
		"MessageSettings of a reader group": uadpSettings(),
		"MessageSettings of a reader":       uadpSettings(),
		"SubscribedDataSet":                 &ua.StandaloneSubscribedDataSetRefDataType{DataSetName: "x"},
		"DataSetSource":                     &ua.PublishedDataSetCustomSourceDataType{CyclicDataSet: true},
		"Address":                           &ua.DatagramConnectionTransportDataType{},
	} {
		cfg := objectsConfiguration()
		eo := ua.NewExtensionObject(v)
		configObjects[at].set(cfg, eo)
		var ce *ConfigError
		require.ErrorAs(t, Validate(cfg), &ce, at)
		require.Equal(t, configObjects[at].path, ce.Path)
		require.Contains(t, ce.Msg, typeName(v), at)
	}
}

// TestConfigObjectsRefusedUpdate: adding a component with such an object
// changes nothing in the runtime.
func TestConfigObjectsRefusedUpdate(t *testing.T) {
	t.Parallel()
	pub, err := New(objectsConfiguration())
	require.NoError(t, err)
	cleanup.Register(t, func() { require.NoError(t, pub.Close()) })
	conn := mustID(t, pub, KindConnection, Root, "c")
	wg, rg := mustID(t, pub, KindWriterGroup, conn, "wg"), mustID(t, pub, KindReaderGroup, conn, "rg")
	components, before := pub.Components(), pub.Configuration()
	for name, tc := range refusedOnWire(t) {
		eo := func() *ua.ExtensionObject { return fromWire(t, tc.b) }
		for what, add := range map[string]func() (ComponentID, error){
			"published data set": func() (ComponentID, error) {
				return pub.AddPublishedDataSet(&ua.PublishedDataSetDataType{Name: "x", DataSetSource: eo()})
			},
			"connection": func() (ComponentID, error) {
				c := UDPConnection("x", "opc.udp://239.0.0.9:4840", uint16(1))
				c.Address = eo()
				return pub.AddConnection(c)
			},
			"writer group": func() (ComponentID, error) {
				g := WriterGroup("x", 9, time.Second)
				g.MessageSettings = eo()
				return pub.AddWriterGroup(conn, g)
			},
			"writer": func() (ComponentID, error) {
				w := DataSetWriter("x", 9, "")
				w.MessageSettings = eo()
				return pub.AddDataSetWriter(wg, w)
			},
			"reader group": func() (ComponentID, error) {
				g := ReaderGroup("x")
				g.MessageSettings = eo()
				return pub.AddReaderGroup(conn, g)
			},
			"reader": func() (ComponentID, error) {
				r := DataSetReader("x", uint16(2), 1, 1, nil)
				r.MessageSettings = eo()
				return pub.AddDataSetReader(rg, r)
			},
			"subscribed data set": func() (ComponentID, error) {
				r := DataSetReader("x", uint16(2), 1, 1, nil)
				r.SubscribedDataSet = eo()
				return pub.AddDataSetReader(rg, r)
			},
		} {
			_, err := add()
			require.ErrorContains(t, err, "encoding TypeId "+tc.id, "%s, %s", what, name)
			require.ErrorIs(t, err, ua.StatusBadConfigurationError)
		}
	}
	require.Equal(t, components, pub.Components())
	require.Equal(t, before, pub.Configuration())
}

// authConnection is a broker connection with the ResourceUri and
// AuthenticationProfileUri res and prof.
func authConnection(res, prof string) *ua.PubSubConnectionDataType {
	c := tsConnection(true)
	c.TransportSettings = ua.NewExtensionObject(&ua.BrokerConnectionTransportDataType{ResourceURI: res, AuthenticationProfileURI: prof})
	return c
}

// TestQueueCredentials: the ResourceUri and AuthenticationProfileUri of a
// WriterGroup, DataSetWriter and DataSetReader override those of the
// connection (Part 14 §6.4.2.3.2, §6.4.2.5.2, §6.4.2.6.2): others than those
// of the connection are refused, at every way into the runtime.
func TestQueueCredentials(t *testing.T) {
	t.Parallel()
	const res, prof = "mqtts://user@broker", "http://opcfoundation.org/UA-Profile/Authentication/mqtt-username"
	group := func(r, p string) *ua.ExtensionObject {
		return ua.NewExtensionObject(&ua.BrokerWriterGroupTransportDataType{QueueName: "q", RequestedDeliveryGuarantee: ua.BrokerTransportQoSAtLeastOnce, ResourceURI: r, AuthenticationProfileURI: p})
	}
	writer := func(r, p string) *ua.ExtensionObject {
		return ua.NewExtensionObject(&ua.BrokerDataSetWriterTransportDataType{QueueName: "q", ResourceURI: r, AuthenticationProfileURI: p})
	}
	reader := func(r, p string) *ua.ExtensionObject {
		return ua.NewExtensionObject(&ua.BrokerDataSetReaderTransportDataType{QueueName: "q", RequestedDeliveryGuarantee: ua.BrokerTransportQoSAtLeastOnce, ResourceURI: r, AuthenticationProfileURI: p})
	}
	places := []struct {
		path  string
		apply func(c *ua.PubSubConnectionDataType, r, p string)
	}{
		{`connection "c": writer group "wg"`, func(c *ua.PubSubConnectionDataType, r, p string) {
			c.WriterGroups[0].TransportSettings = group(r, p)
		}},
		{`connection "c": writer group "wg": writer "w"`, func(c *ua.PubSubConnectionDataType, r, p string) {
			c.WriterGroups[0].DataSetWriters[0].TransportSettings = writer(r, p)
		}},
		{`connection "c": reader group "rg": reader "r"`, func(c *ua.PubSubConnectionDataType, r, p string) {
			c.ReaderGroups[0].DataSetReaders[0].TransportSettings = reader(r, p)
		}},
	}
	for _, place := range places {
		for field, v := range map[string][2]string{"ResourceUri": {"mqtts://other@broker", ""}, "AuthenticationProfileUri": {"", "urn:other"}} {
			c := authConnection(res, prof)
			place.apply(c, v[0], v[1])
			var ce *ConfigError
			require.ErrorAs(t, Validate(NewConfiguration(nil, c)), &ce)
			require.Equal(t, place.path+": TransportSettings."+field, ce.Path)

			// Added to a runtime with the connection.
			bare := authConnection(res, prof)
			bare.WriterGroups, bare.ReaderGroups = nil, nil
			p, err := New(NewConfiguration(nil, bare))
			require.NoError(t, err)
			cleanup.Register(t, func() { require.NoError(t, p.Close()) })
			conn := mustID(t, p, KindConnection, Root, "c")
			if strings.Contains(place.path, "reader") {
				_, err = p.AddReaderGroup(conn, c.ReaderGroups[0])
			} else {
				_, err = p.AddWriterGroup(conn, c.WriterGroups[0])
			}
			require.ErrorAs(t, err, &ce)
			require.Equal(t, place.path+": TransportSettings."+field, ce.Path)
			require.Len(t, p.Components(), 1)

			good := authConnection(res, prof)
			wg, err := p.AddWriterGroup(conn, good.WriterGroups[0])
			require.NoError(t, err)
			rg, err := p.AddReaderGroup(conn, good.ReaderGroups[0])
			require.NoError(t, err)
			w, r := DataSetWriter("w2", 2, ""), DataSetReader("r2", uint16(2), 1, 1, nil)
			w.TransportSettings, r.TransportSettings = writer(v[0], v[1]), reader(v[0], v[1])
			_, err = p.AddDataSetWriter(wg, w)
			require.ErrorContains(t, err, `writer "w2": TransportSettings.`+field)
			_, err = p.AddDataSetReader(rg, r)
			require.ErrorContains(t, err, `reader "r2": TransportSettings.`+field)
		}
		// Those of the connection, and none, ask for nothing else.
		for _, v := range [][2]string{{res, prof}, {res, ""}, {"", ""}} {
			c := authConnection(res, prof)
			place.apply(c, v[0], v[1])
			require.NoError(t, Validate(NewConfiguration(nil, c)))
		}
	}
}

// TestConnectionCredentials: a connection whose TransportSettings name
// credentials is not opened without any: it is in the Error state (Part 14
// §6.4.2.2.2) until the WithTransportConfig hook has them.
func TestConnectionCredentials(t *testing.T) {
	t.Parallel()
	cert := &tls.Config{Certificates: []tls.Certificate{{}}}
	get := &tls.Config{GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return nil, nil }}
	for name, tc := range map[string]struct {
		res, prof string
		cfg       func(*transport.Config)
		refused   bool
	}{
		"nothing asked for":             {},
		"resource":                      {res: "r", refused: true},
		"profile":                       {prof: "p", refused: true},
		"resource, TLS":                 {res: "r", cfg: func(c *transport.Config) { c.TLSConfig = &tls.Config{} }, refused: true},
		"resource, user":                {res: "r", cfg: func(c *transport.Config) { c.Username = "u" }},
		"resource, user property":       {res: "r", cfg: func(c *transport.Config) { c.Properties = map[string]string{"username": "u"} }},
		"resource, certificate":         {res: "r", cfg: func(c *transport.Config) { c.TLSConfig = cert }},
		"profile, certificate callback": {prof: "p", cfg: func(c *transport.Config) { c.TLSConfig = get }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := authConnection(tc.res, tc.prof)
			p, err := New(NewConfiguration(nil, c), WithTransportConfig(func(_ *ua.PubSubConnectionDataType, cfg *transport.Config) {
				if tc.cfg != nil {
					tc.cfg(cfg)
				}
			}))
			require.NoError(t, err)
			p.lock()
			_, err = p.transportConfig(p.conns[0], p.conns[0].url, "")
			p.unlock()
			if tc.refused {
				require.ErrorIs(t, err, errNoCredentials)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

// TestKeyCredentials: a connection with a ResourceUri gets the KeyCredential
// with it (OPC 10000-14 §6.4.2.2.1), a ProfileUri of the AuthenticationProfileUri
// (§6.4.2.2.2) and the transport, for a broker of its EndpointUrls only; without
// one it has no credentials.
func TestKeyCredentials(t *testing.T) {
	t.Parallel()
	const res, other = "mqtts://user@broker", "urn:other"
	cred := func(change func(c *KeyCredential)) KeyCredential {
		c := KeyCredential{ResourceURI: res, ProfileURI: ProfileMQTTUserName, EndpointURLs: []string{"mqtts://Broker:8883", "mqtt://b2:99"}, CredentialID: "user", Secret: "s3cret"}
		change(&c)
		return c
	}
	plain := cred(func(*KeyCredential) {})
	amqp := cred(func(c *KeyCredential) {
		c.ProfileURI, c.EndpointURLs = ProfileAMQPSASLPlain, []string{"amqps://broker/path"}
	})
	for name, tc := range map[string]struct {
		res, prof, url string
		creds          []KeyCredential
		user           string
	}{
		"default port":       {res, "", "mqtts://broker", []KeyCredential{plain}, "user"},
		"second endpoint":    {res, ProfileMQTTUserName, "mqtt://b2:99", []KeyCredential{plain}, "user"},
		"amqp":               {res, "", "amqps://BROKER:5671", []KeyCredential{plain, amqp}, "user"},
		"first that fits":    {res, "", "mqtts://broker", []KeyCredential{amqp, plain}, "user"},
		"other resource":     {other, "", "mqtts://broker", []KeyCredential{plain}, ""},
		"other profile":      {res, ProfileAMQPSASLPlain, "mqtts://broker", []KeyCredential{plain}, ""},
		"profile not of it":  {res, ProfileAMQPSASLPlain, "mqtts://broker", []KeyCredential{amqp}, ""},
		"other host":         {res, "", "mqtts://evil", []KeyCredential{plain}, ""},
		"other port":         {res, "", "mqtts://broker:1", []KeyCredential{plain}, ""},
		"without TLS":        {res, "", "mqtt://broker:8883", []KeyCredential{plain}, ""},
		"user in the URL":    {res, "", "mqtts://x@broker", []KeyCredential{plain}, ""},
		"no broker":          {res, "", "opc.udp://broker:4840", []KeyCredential{plain}, ""},
		"no URL":             {res, "", "mqtts://%zz", []KeyCredential{plain}, ""},
		"no host":            {res, "", "mqtts://:8883", []KeyCredential{plain}, ""},
		"no EndpointUrls":    {res, "", "mqtts://broker", []KeyCredential{cred(func(c *KeyCredential) { c.EndpointURLs = nil })}, ""},
		"no CredentialId":    {res, "", "mqtts://broker", []KeyCredential{cred(func(c *KeyCredential) { c.CredentialID = "" })}, ""},
		"profile, not asked": {"", ProfileMQTTUserName, "mqtts://broker", []KeyCredential{plain}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p, err := New(NewConfiguration(nil, authConnection(tc.res, tc.prof)), WithKeyCredentials(nil),
				WithKeyCredentials(func(string) []KeyCredential { return nil }),
				WithKeyCredentials(func(r string) []KeyCredential {
					require.Equal(t, tc.res, r)
					return tc.creds
				}))
			require.NoError(t, err)
			p.lock()
			cfg, err := p.transportConfig(p.conns[0], tc.url, "")
			p.unlock()
			require.Equal(t, tc.user, cfg.Username)
			if tc.user == "" {
				require.ErrorIs(t, err, errNoCredentials)
				require.Empty(t, cfg.Password)
				return
			}
			require.NoError(t, err)
			require.Equal(t, "s3cret", cfg.Password)
		})
	}

	// The credentials of the hook come first, and a lookup that panics leaves
	// the connection without.
	p, err := New(NewConfiguration(nil, authConnection(res, "")),
		WithTransportConfig(func(_ *ua.PubSubConnectionDataType, cfg *transport.Config) { cfg.Username = "hook" }),
		WithKeyCredentials(func(string) []KeyCredential { panic("lookup bug") }))
	require.NoError(t, err)
	p.lock()
	cfg, err := p.transportConfig(p.conns[0], "mqtts://broker", "")
	p.unlock()
	require.NoError(t, err)
	require.Equal(t, "hook", cfg.Username)
	p, err = New(NewConfiguration(nil, authConnection(res, "")), WithKeyCredentials(func(string) []KeyCredential { panic("lookup bug") }))
	require.NoError(t, err)
	p.lock()
	_, err = p.transportConfig(p.conns[0], "mqtts://broker", "")
	p.unlock()
	require.ErrorIs(t, err, errTransportConfig)

	// The secret is not printed.
	var log bytes.Buffer
	slog.New(slog.NewJSONHandler(&log, nil)).Info("x", "c", plain)
	b, err := json.Marshal(plain)
	require.NoError(t, err)
	for _, s := range []string{fmt.Sprint(plain), fmt.Sprintf("%+v %#v %v", plain, plain, []KeyCredential{plain}), log.String(), string(b)} {
		require.Contains(t, s, res)
		require.NotContains(t, s, "s3cret")
	}
}

// TestConnectionCredentialsState: the connection without credentials is in
// the Error state and nothing is opened; with credentials it opens.
func TestConnectionCredentialsState(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	opened := make(chan struct{}, 64)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
			opened <- struct{}{}
		}
	}()
	cleanup.Register(t, func() { _ = ln.Close() })
	c := authConnection("mqtts://user@broker", "")
	c.Address = ua.NewExtensionObject(&ua.NetworkAddressURLDataType{URL: "mqtt://" + ln.Addr().String()})
	user := make(chan string, 1)
	p, err := New(NewConfiguration(nil, c), WithRetryInterval(time.Millisecond),
		WithTransportConfig(func(conn *ua.PubSubConnectionDataType, cfg *transport.Config) {
			require.Equal(t, "mqtts://user@broker", brokerAuthOf(conn.TransportSettings).resource)
			select {
			case cfg.Username = <-user:
			default:
			}
		}))
	require.NoError(t, err)
	cleanup.Register(t, func() { require.NoError(t, p.Close()) })
	require.NoError(t, p.Start(t.Context()))
	conn := mustID(t, p, KindConnection, Root, "c")
	require.Eventually(t, func() bool {
		st, err := p.Status(conn)
		return err == nil && st.State == ua.PubSubStateError && errors.Is(st.LastError, errNoCredentials)
	}, 5*time.Second, time.Millisecond)
	require.Empty(t, opened)
	user <- "user"
	select {
	case <-opened:
	case <-time.After(10 * time.Second):
		t.Fatal("not opened")
	}
}

// §7.3.2.1: "A PubSubConnection for UDP shall have a unique Address across all
// PubSubConnections of an OPC UA Application".
func TestUniqueUDPAddress(t *testing.T) {
	t.Parallel()
	conn := func(name, url, iface string) *ua.PubSubConnectionDataType {
		c := UDPConnection(name, url, uint16(1))
		c.Address = ua.NewExtensionObject(&ua.NetworkAddressURLDataType{URL: url, NetworkInterface: iface})
		return c
	}
	for name, tc := range map[string]struct {
		a, b  [2]string
		taken bool
	}{
		"multicast":               {[2]string{"opc.udp://239.0.0.1:4840"}, [2]string{"opc.udp://239.0.0.1:4840"}, true},
		"default port":            {[2]string{"opc.udp://239.0.0.1:4840"}, [2]string{"opc.udp://239.0.0.1"}, true},
		"notation":                {[2]string{"opc.udp://[ff02::1]"}, [2]string{"opc.udp://[FF02:0:0::1]:4840/"}, true},
		"broadcast":               {[2]string{"opc.udp://255.255.255.255"}, [2]string{"opc.udp://255.255.255.255"}, true},
		"localhost":               {[2]string{"opc.udp://localhost"}, [2]string{"opc.udp://LOCALHOST:4840"}, true},
		"same NetworkInterface":   {[2]string{"opc.udp://239.0.0.1", "eth0"}, [2]string{"opc.udp://239.0.0.1", "eth0"}, true},
		"other NetworkInterface":  {[2]string{"opc.udp://239.0.0.1", "eth0"}, [2]string{"opc.udp://239.0.0.1", "eth1"}, false},
		"other port":              {[2]string{"opc.udp://localhost:4840"}, [2]string{"opc.udp://localhost:4841"}, false},
		"other group":             {[2]string{"opc.udp://239.0.0.1"}, [2]string{"opc.udp://239.0.0.2"}, false},
		"the destination of both": {[2]string{"opc.udp://127.0.0.1:4840"}, [2]string{"opc.udp://127.0.0.1:4840"}, false},
	} {
		a, b := conn("a", tc.a[0], tc.a[1]), conn("b", tc.b[0], tc.b[1])
		p, err := New(NewConfiguration(nil, a))
		require.NoError(t, err, name)
		_, added := p.AddConnection(b)
		for _, err := range []error{Validate(NewConfiguration(nil, a, b)), added} {
			if !tc.taken {
				require.NoError(t, err, name)
				continue
			}
			var ce *ConfigError
			require.ErrorAs(t, err, &ce, name)
			require.ErrorIs(t, err, ua.StatusBadConfigurationError, name)
			require.ErrorContains(t, err, `connection "b": Address: is that of connection "a"`, name)
		}
	}
	// Another transport has no such rule.
	url := memURL(t)
	require.NoError(t, Validate(NewConfiguration(nil, memConnection("a", url, nil), memConnection("b", url, nil))))
}
