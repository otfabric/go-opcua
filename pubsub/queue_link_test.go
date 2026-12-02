// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	imqtt "github.com/otfabric/go-opcua/internal/mqtt"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/mqttbroker"
	"github.com/otfabric/go-opcua/pubsub/transport"
	"github.com/otfabric/go-opcua/pubsub/transport/mqtt"
	"github.com/otfabric/go-opcua/pubsub/uadp"
	"github.com/otfabric/go-opcua/ua"
)

// groupQueue, writerQueue and readerQueue are broker TransportSettings with a
// ResourceUri.
func groupQueue(queue, res string) *ua.ExtensionObject {
	return ua.NewExtensionObject(&ua.BrokerWriterGroupTransportDataType{QueueName: queue, ResourceURI: res, RequestedDeliveryGuarantee: ua.BrokerTransportQoSAtLeastOnce})
}

func writerQueue(queue, meta, res string) *ua.ExtensionObject {
	return ua.NewExtensionObject(&ua.BrokerDataSetWriterTransportDataType{QueueName: queue, MetaDataQueueName: meta, ResourceURI: res})
}

func readerQueue(queue, meta, res string) *ua.ExtensionObject {
	return ua.NewExtensionObject(&ua.BrokerDataSetReaderTransportDataType{QueueName: queue, MetaDataQueueName: meta, ResourceURI: res, RequestedDeliveryGuarantee: ua.BrokerTransportQoSAtLeastOnce})
}

// TestQueueAuth: the ResourceUri and AuthenticationProfileUri that are not empty
// override those above (Part 14 §6.4.2.3.2, §6.4.2.5.2, §6.4.2.6.2).
func TestQueueAuth(t *testing.T) {
	t.Parallel()
	conn := func(res, prof string) *ua.ExtensionObject {
		return ua.NewExtensionObject(&ua.BrokerConnectionTransportDataType{ResourceURI: res, AuthenticationProfileURI: prof})
	}
	group := func(res, prof string) *ua.ExtensionObject {
		return ua.NewExtensionObject(&ua.BrokerWriterGroupTransportDataType{ResourceURI: res, AuthenticationProfileURI: prof})
	}
	for _, tc := range []struct {
		settings []*ua.ExtensionObject
		want     brokerAuth
	}{
		{[]*ua.ExtensionObject{conn("c", "p")}, brokerAuth{}},
		{[]*ua.ExtensionObject{conn("c", "p"), nil, nil}, brokerAuth{}},
		{[]*ua.ExtensionObject{conn("c", "p"), group("c", "")}, brokerAuth{}},
		{[]*ua.ExtensionObject{conn("c", "p"), group("g", "")}, brokerAuth{"g", "p"}},
		{[]*ua.ExtensionObject{conn("c", "p"), group("g", "q"), writerQueue("", "", "w")}, brokerAuth{"w", "q"}},
		{[]*ua.ExtensionObject{conn("c", "p"), group("g", ""), writerQueue("", "", "c")}, brokerAuth{}},
		{[]*ua.ExtensionObject{nil, readerQueue("", "", "r")}, brokerAuth{"r", ""}},
	} {
		require.Equal(t, tc.want, queueAuth(tc.settings...))
	}
}

// TestQueueCredentialsConfig: credentials of a DataSetWriter without a queue of
// its own are refused at every way into the runtime; the QueueName of the writer of
// Actions is not used (Part 14 §6.2.11.2.3 Table 85).
func TestQueueCredentialsConfig(t *testing.T) {
	t.Parallel()
	c := authConnection("conn", "")
	require.NoError(t, Validate(NewConfiguration(nil, c)))
	c.WriterGroups[0].DataSetWriters[0].TransportSettings = writerQueue("", "", "other")
	var ce *ConfigError
	require.ErrorAs(t, Validate(NewConfiguration(nil, c)), &ce)
	require.Equal(t, `connection "c": writer group "wg": writer "w": TransportSettings`, ce.Path)
	c.WriterGroups[0].DataSetWriters[0].TransportSettings = writerQueue("", "", "conn")
	require.NoError(t, Validate(NewConfiguration(nil, c)))

	p, err := New(NewConfiguration(nil, authConnection("conn", "")))
	require.NoError(t, err)
	cleanup.Register(t, func() { require.NoError(t, p.Close()) })
	conn := mustID(t, p, KindConnection, Root, "c")
	wg := mustID(t, p, KindWriterGroup, conn, "wg")
	w := DataSetWriter("w2", 2, "")
	w.TransportSettings = writerQueue("", "", "other")
	_, err = p.AddDataSetWriter(wg, w)
	require.ErrorAs(t, err, &ce)
	bad := authConnection("conn", "").WriterGroups[0]
	bad.Name, bad.WriterGroupID, bad.DataSetWriters[0].TransportSettings = "wg2", 2, w.TransportSettings
	_, err = p.AddWriterGroup(conn, bad)
	require.ErrorAs(t, err, &ce)

	action := PublishedActions("act", nil, nil, ActionTargetOf(1, "t"))
	g := JSONWriterGroup("wg", 1, 0, "q", DataSetWriter("a", 1, "act"))
	g.TransportSettings = groupQueue("q", "other")
	b := AttachWriterGroups(MQTTConnection("c", "mqtts://broker", uint16(1), MappingJSON), g)
	require.NoError(t, Validate(NewConfiguration([]*ua.PublishedDataSetDataType{action}, b)))
	g.DataSetWriters[0].TransportSettings = writerQueue("a", "", "own")
	require.ErrorAs(t, Validate(NewConfiguration([]*ua.PublishedDataSetDataType{action}, b)), &ce)
	g.DataSetWriters[0].TransportSettings = writerQueue("", "a/meta", "own")
	require.NoError(t, Validate(NewConfiguration([]*ua.PublishedDataSetDataType{action}, b)))
}

// TestLinkConfig: the transport of a queue has the KeyCredential of its
// ResourceUri and nothing of the credentials and the MQTT session of the
// connection.
func TestLinkConfig(t *testing.T) {
	t.Parallel()
	cred := KeyCredential{ResourceURI: "queue", ProfileURI: ProfileMQTTUserName, EndpointURLs: []string{"mqtts://broker"}, CredentialID: "user", Secret: "s3cret"}
	shared := map[string]string{"username": "conn", "password": "conn", "client-id": "cid", mqtt.PropClientID: "cid5", "keep-alive": "1"}
	hook := WithTransportConfig(func(_ *ua.PubSubConnectionDataType, cfg *transport.Config) {
		cfg.URL, cfg.Username, cfg.Password, cfg.ClientID, cfg.Properties = "mqtts://broker", "conn", "conn", "cid", shared
	})
	config := func(auth brokerAuth, opts ...Option) (openConfig, error) {
		p, err := New(NewConfiguration(nil, authConnection("conn", "")), opts...)
		require.NoError(t, err)
		p.lock()
		defer p.unlock()
		return p.linkConfig(p.conns[0], auth)
	}
	lookup := WithKeyCredentials(func(string) []KeyCredential { return []KeyCredential{cred} })
	cfg, err := config(brokerAuth{"queue", ""}, hook, lookup)
	require.NoError(t, err)
	require.Equal(t, "user", cfg.Username)
	require.Equal(t, "s3cret", cfg.Password)
	require.Regexp(t, "^cid-[0-9a-f]{8}$", cfg.ClientID)
	require.Equal(t, map[string]string{"client-id": cfg.ClientID, mqtt.PropClientID: "cid5" + cfg.ClientID[3:], "keep-alive": "1"}, cfg.Properties)
	require.Equal(t, "cid", shared["client-id"])
	again, err := config(brokerAuth{"queue", ""}, hook, lookup)
	require.NoError(t, err)
	require.Equal(t, cfg.ClientID, again.ClientID, "a session that is kept is found again")

	// Never those of the connection.
	for _, auth := range []brokerAuth{{"other", ""}, {"queue", ProfileAMQPSASLPlain}, {"", ProfileMQTTUserName}} {
		cfg, err := config(auth, hook, lookup)
		require.ErrorIs(t, err, errNoCredentials)
		require.Empty(t, cfg.Username+cfg.Password)
	}
	_, err = config(brokerAuth{"queue", ""}, hook)
	require.ErrorIs(t, err, errNoCredentials)
	_, err = config(brokerAuth{"queue", ""}, hook, WithKeyCredentials(func(string) []KeyCredential { panic("bug") }))
	require.ErrorIs(t, err, errTransportConfig)
	_, err = config(brokerAuth{"queue", ""}, WithTransportConfig(func(*ua.PubSubConnectionDataType, *transport.Config) { panic("bug") }))
	require.ErrorIs(t, err, errTransportConfig)
}

// authBroker is a broker with the users conn, wg, w and r, whose passwords are
// their names, and a KeyCredential for each.
type authBroker struct {
	*mqttbroker.Broker

	mu sync.Mutex
	// users are the user names by client identifier, from those that published
	// to a queue.
	users map[string]string
	from  map[string]map[string]bool
	// secrets are the secrets of the KeyCredentials by ResourceUri.
	secrets map[string]string
	refuse  map[string]bool
}

func newAuthBroker(t *testing.T) *authBroker {
	t.Helper()
	b := &authBroker{users: map[string]string{}, from: map[string]map[string]bool{}, secrets: map[string]string{}, refuse: map[string]bool{}}
	accepted := map[string]string{}
	for _, u := range []string{"conn", "wg", "w", "r"} {
		accepted[u], b.secrets[u] = u, u
	}
	b.Broker = mqttbroker.New(mqttbroker.Options{Users: accepted,
		OnConnect: func(p *imqtt.Connect) {
			b.mu.Lock()
			defer b.mu.Unlock()
			if p.Username != nil {
				b.users[p.ClientID] = *p.Username
			}
		},
		OnPublish: func(client string, p *imqtt.Publish) {
			b.mu.Lock()
			defer b.mu.Unlock()
			if b.from[p.Topic] == nil {
				b.from[p.Topic] = map[string]bool{}
			}
			b.from[p.Topic][b.users[client]] = true
		},
		RefuseFilter: func(f string) bool {
			b.mu.Lock()
			defer b.mu.Unlock()
			return b.refuse[f]
		},
	})
	require.NoError(t, b.Start())
	cleanup.Register(t, b.Close)
	return b
}

func (b *authBroker) set(res, secret string, refused ...string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.secrets[res] = secret
	clear(b.refuse)
	for _, f := range refused {
		b.refuse[f] = true
	}
}

func (b *authBroker) publishers(queue string) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []string
	for u := range b.from[queue] {
		out = append(out, u)
	}
	return out
}

func (b *authBroker) credentials() Option {
	return WithKeyCredentials(func(res string) []KeyCredential {
		// The broker calls its hooks, which lock b.mu, with the lock URL takes.
		url := b.URL()
		b.mu.Lock()
		defer b.mu.Unlock()
		return []KeyCredential{{ResourceURI: res, ProfileURI: ProfileMQTTUserName, EndpointURLs: []string{url}, CredentialID: res, Secret: b.secrets[res]}}
	})
}

// connection is a connection with the ResourceUri res.
func (b *authBroker) connection(name, res string) *ua.PubSubConnectionDataType {
	c := MQTTConnection(name, b.URL(), uint16(1), MappingJSON)
	c.TransportSettings = ua.NewExtensionObject(&ua.BrokerConnectionTransportDataType{ResourceURI: res})
	return c
}

func eventuallyState(t *testing.T, p *PubSub, kind ComponentKind, name string, want ua.PubSubState) {
	t.Helper()
	require.Eventually(t, func() bool {
		for _, c := range p.Components() {
			if c.Kind == kind && c.Name == name {
				return c.State == want
			}
		}
		return false
	}, 10*time.Second, 2*time.Millisecond, "%s %q is not %v", kind, name, want)
}

// TestQueueCredentials: the queues of a WriterGroup, DataSetWriter and
// DataSetReader with a ResourceUri are accessed with its KeyCredential, the
// others with that of the connection (Part 14 §6.4.2.3.2, §6.4.2.5.2,
// §6.4.2.6.2). What has none that the broker takes is in the Error state, and the
// others run.
func TestQueueCredentials(t *testing.T) {
	t.Parallel()
	b := newAuthBroker(t)
	for _, u := range []string{"wg", "r", "w"} {
		b.set(u, "wrong", "own")
	}
	ds := NewMemoryDataSource()
	require.NoError(t, ds.Set(nodeA, int32(1)))
	require.NoError(t, ds.Set(nodeB, int32(2)))
	require.NoError(t, ds.Set(nodeC, int32(3)))
	plain := JSONWriterGroup("plain", 1, 10*time.Millisecond, "plain", DataSetWriter("p", 1, "pds"))
	shared, own, meta := DataSetWriter("shared", 2, "pds"), DataSetWriter("own", 3, "pds"), DataSetWriter("meta", 4, "pds")
	own.TransportSettings, meta.TransportSettings = writerQueue("own", "own/meta", "w"), writerQueue("", "meta/meta", "conn")
	group := JSONWriterGroup("group", 2, 10*time.Millisecond, "", shared, own, meta)
	group.TransportSettings = groupQueue("group", "wg")
	readers := func(res string) *ua.ReaderGroupDataType {
		var rs []*ua.DataSetReaderDataType
		for i, q := range []string{"plain", "group", "own"} {
			r := DataSetReader("r-"+q, uint16(1), 0, uint16(i+1), nil)
			r.TransportSettings = readerQueue(q, "", res)
			rs = append(rs, r)
		}
		rs[2].TransportSettings = readerQueue("own", "own/meta", res)
		return ReaderGroup("rg", rs...)
	}
	rec := &recorder{}
	p := start(t, NewConfiguration([]*ua.PublishedDataSetDataType{testPDS("pds")},
		AttachReaderGroups(AttachWriterGroups(b.connection("c", "conn"), plain, group), readers("r"))),
		WithDataSource(ds), WithDataSetHandler(rec.handler), WithRetryInterval(10*time.Millisecond), b.credentials(),
		WithChunkReassembly(uadp.ReassemblerOptions{Timeout: time.Millisecond}))
	eventuallyState(t, p, KindWriterGroup, "group", ua.PubSubStateError)
	eventuallyState(t, p, KindDataSetReader, "r-group", ua.PubSubStateError)
	eventuallyState(t, p, KindWriterGroup, "plain", ua.PubSubStateOperational)
	b.set("wg", "wg", "own")
	b.set("r", "r", "own")
	eventuallyState(t, p, KindDataSetWriter, "own", ua.PubSubStateError)
	eventuallyState(t, p, KindDataSetWriter, "shared", ua.PubSubStateOperational)
	eventuallyState(t, p, KindDataSetWriter, "meta", ua.PubSubStateOperational)
	eventuallyState(t, p, KindDataSetReader, "r-group", ua.PubSubStateOperational)
	require.Empty(t, b.publishers("own"))
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	require.ErrorIs(t, p.Ready(ctx), context.DeadlineExceeded, "the transport of a queue is not open")
	cancel()

	// The credential and the subscription are tried again.
	b.set("w", "w", "own")
	eventuallyState(t, p, KindDataSetWriter, "own", ua.PubSubStateOperational)
	b.set("w", "w")
	eventuallyState(t, p, KindDataSetReader, "r-own", ua.PubSubStateOperational)
	ctx, cancel = context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	require.NoError(t, p.Ready(ctx))
	for queue, user := range map[string]string{"plain": "conn", "group": "wg", "own": "w", "own/meta": "w", "meta/meta": "conn"} {
		require.Eventually(t, func() bool { return len(b.publishers(queue)) > 0 }, 10*time.Second, 2*time.Millisecond, queue)
		require.Equal(t, []string{user}, b.publishers(queue), queue)
	}
	require.Equal(t, 4, b.ClientCount(), "conn, wg, w and r")
	// Each reader has the messages of its queue once, over its transport.
	for _, d := range rec.dataSets() {
		require.Contains(t, []string{"r-plain", "r-group", "r-own"}, d.ReaderName)
	}

	// What is not used is closed.
	conn := mustID(t, p, KindConnection, Root, "c")
	rg := mustID(t, p, KindReaderGroup, conn, "rg")
	require.NoError(t, p.Disable(rg))
	require.Eventually(t, func() bool { return b.ClientCount() == 3 }, 10*time.Second, 2*time.Millisecond)
	// The place of a disabled writer with a queue of its own.
	require.NoError(t, p.Disable(mustID(t, p, KindDataSetWriter, mustID(t, p, KindWriterGroup, conn, "group"), "own")))
	require.Eventually(t, func() bool { return b.ClientCount() == 2 }, 10*time.Second, 2*time.Millisecond)
	require.NoError(t, p.Disable(conn))
	require.Eventually(t, func() bool { return b.ClientCount() == 0 }, 10*time.Second, 2*time.Millisecond)
}

// TestQueueCredentialsOnly: a connection without authentication settings whose
// queues all have credentials is not opened without any (Part 14 §6.4.2.2.1:
// anonymous authentication is assumed "unless authentication settings are
// provided on a subordinated WriterGroup or a DataSetWriter"), until something
// uses it.
func TestQueueCredentialsOnly(t *testing.T) {
	t.Parallel()
	b := newAuthBroker(t)
	ds := NewMemoryDataSource()
	w := DataSetWriter("w", 1, "pds")
	w.TransportSettings = writerQueue("q", "", "w")
	g := JSONWriterGroup("g", 1, 10*time.Millisecond, "unused", w)
	r := DataSetReader("r", uint16(1), 0, 1, nil)
	r.TransportSettings = readerQueue("q", "", "r")
	p := start(t, NewConfiguration([]*ua.PublishedDataSetDataType{testPDS("pds")},
		AttachReaderGroups(AttachWriterGroups(b.connection("c", ""), g), ReaderGroup("rg", r))),
		WithDataSource(ds), WithRetryInterval(10*time.Millisecond), b.credentials())
	eventuallyState(t, p, KindConnection, "c", ua.PubSubStateOperational)
	eventuallyState(t, p, KindDataSetReader, "r", ua.PubSubStateOperational)
	require.Equal(t, 2, b.ClientCount())
	require.Equal(t, []string{"w"}, b.publishers("q"))
	conn := mustID(t, p, KindConnection, Root, "c")
	plain := DataSetReader("plain", uint16(1), 0, 1, nil)
	plain.TransportSettings = readerQueue("q", "", "")
	rid, err := p.AddDataSetReader(mustID(t, p, KindReaderGroup, conn, "rg"), plain)
	require.NoError(t, err)
	eventuallyState(t, p, KindConnection, "c", ua.PubSubStateError)
	require.NoError(t, p.RemoveDataSetReader(rid))
	eventuallyState(t, p, KindDataSetReader, "r", ua.PubSubStateOperational)

	ctx := context.Background()
	require.ErrorIs(t, idleConn{}.Send(ctx, nil, transport.PublishOptions{}), errIdle)
	_, err = idleConn{}.Subscribe(ctx, "", 0, nil)
	require.ErrorIs(t, err, errIdle)
	require.Zero(t, idleConn{}.MaxMessageSize())
	require.NoError(t, idleConn{}.Close())
}

// TestUnused: what uses the transport of a connection.
func TestUnused(t *testing.T) {
	t.Parallel()
	group := func(res string, writers ...*ua.DataSetWriterDataType) *ua.PubSubConnectionDataType {
		g := JSONWriterGroup("g", 1, time.Hour, "", writers...)
		g.TransportSettings = groupQueue("q", res)
		return AttachWriterGroups(MQTTConnection("c", "mqtts://broker", uint16(1), MappingJSON), g)
	}
	writer := func(queue, meta, res string) *ua.DataSetWriterDataType {
		w := DataSetWriter("w", 1, "")
		w.TransportSettings = writerQueue(queue, meta, res)
		return w
	}
	action := writer("", "m", "w")
	action.DataSetName = "act"
	withConn := group("g")
	withConn.TransportSettings = ua.NewExtensionObject(&ua.BrokerConnectionTransportDataType{ResourceURI: "c"})
	for name, tc := range map[string]struct {
		c    *ua.PubSubConnectionDataType
		want bool
	}{
		"nothing":             {MQTTConnection("c", "mqtts://broker", uint16(1), MappingJSON), false},
		"the connection":      {withConn, false},
		"group":               {group("g"), true},
		"group, writer":       {group("g", DataSetWriter("w", 1, "")), true},
		"plain group":         {group(""), false},
		"plain writer":        {group("", DataSetWriter("w", 1, "")), false},
		"writer":              {group("", writer("w", "", "w")), true},
		"metadata of writer":  {group("", writer("", "m", "w")), false},
		"metadata, own group": {group("g", writer("", "m", "w")), true},
		"action":              {group("", action), false},
		"action, own group":   {group("g", action), true},
	} {
		p, err := New(NewConfiguration([]*ua.PublishedDataSetDataType{PublishedActions("act", nil, nil, ActionTargetOf(1, "t"))}, tc.c))
		require.NoError(t, err, name)
		require.Equal(t, tc.want, p.conns[0].unused(), name)
	}
	var l queueLink
	l.kick = make(chan struct{}, 1)
	l.setTopics(map[string]byte{"a": 1})
	l.setTopics(map[string]byte{"a": 1})
	l.setTopics(map[string]byte{"b": 1})
	require.Len(t, l.kick, 1)
	var c connection
	require.Nil(t, c.linkTC(brokerAuth{"x", ""}))
	open, err := c.linkState(brokerAuth{"x", ""})
	require.False(t, open)
	require.NoError(t, err)
}

// TestQueueCredentialsClose: a runtime is closed while a transport of a queue
// waits for the next attempt to open.
func TestQueueCredentialsClose(t *testing.T) {
	t.Parallel()
	b := newAuthBroker(t)
	b.set("r", "wrong")
	r := DataSetReader("r", uint16(1), 0, 1, nil)
	r.TransportSettings = readerQueue("q", "", "r")
	p, err := New(NewConfiguration(nil, AttachReaderGroups(b.connection("c", "conn"), ReaderGroup("rg", r))), WithRetryInterval(time.Hour), b.credentials())
	require.NoError(t, err)
	require.NoError(t, p.Start(context.Background()))
	eventuallyState(t, p, KindDataSetReader, "r", ua.PubSubStateError)
	require.NoError(t, p.Close())
}

// TestQueueCredentialsActions: the requests of the Actions of a WriterGroup with a
// ResourceUri are received, and the responses sent, with its KeyCredential, and the
// ActionMetaData of a DataSetWriter with its own (Part 14 §6.4.2.3.2, §6.4.2.5.2,
// §6.2.11.2.3). A request to another queue is none of the group.
func TestQueueCredentialsActions(t *testing.T) {
	t.Parallel()
	for _, m := range []MessageMapping{MappingJSON, MappingUADP} {
		t.Run(fmt.Sprint(m), func(t *testing.T) {
			t.Parallel()
			b := newAuthBroker(t)
			const queue, meta = "q/action-request/1/Actions", "meta"
			b.set("w", "w", queue)
			connection := func(name, res string, id uint16) *ua.PubSubConnectionDataType {
				c := b.connection(name, res)
				c.PublisherID = ua.MustVariant(id)
				if m == MappingUADP {
					c.TransportProfileURI = MQTTConnection(name, b.URL(), id, m).TransportProfileURI
				}
				return c
			}
			cfg, _ := brokerActionPair(connection("Responder", "conn", 1), nil, m, queue)
			conn := cfg.Connections[0]
			g := conn.WriterGroups[0]
			g.TransportSettings = groupQueue(queue, "wg")
			g.DataSetWriters[0].TransportSettings = writerQueue("", meta, "w")
			// A queue the Responder receives from with other credentials.
			r := DataSetReader("r", uint16(9), 0, 9, nil)
			r.TransportSettings = readerQueue("other", "", "conn")
			AttachReaderGroups(conn, ReaderGroup("rg", r))
			var calls atomic.Int32
			opts := []Option{b.credentials(), WithActionResponseTopics("response"), WithActionHandler("Calc", 1, func(ctx context.Context, in []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
				calls.Add(1)
				return addHandler(ctx, in)
			})}
			resp := startReal(t, cfg, opts...)
			// Not Operational before it hears requests.
			eventuallyState(t, resp, KindWriterGroup, "Actions", ua.PubSubStatePreOperational)
			b.set("w", "w")
			req := startReal(t, NewConfiguration(nil, connection("Requestor", "r", 2)), b.credentials())
			tg := calcTarget()
			tg.RequestAddress, tg.MetaDataAddress, tg.ResponseAddress = queue, meta, "response"
			// The writer takes requests once the transport of its own queue is open.
			eventuallyState(t, resp, KindDataSetWriter, "CalcWriter", ua.PubSubStateOperational)
			e2eCall(t, resp, req, tg)
			require.Equal(t, []string{"wg"}, b.publishers("response"))
			require.Equal(t, []string{"r"}, b.publishers(queue))
			require.Eventually(t, func() bool { return len(b.publishers(meta)) > 0 }, 10*time.Second, 2*time.Millisecond)
			require.Equal(t, []string{"w"}, b.publishers(meta))
			_, err := req.DiscoverAction(context.Background(), tg)
			require.NoError(t, err)

			n := calls.Load()
			tg.RequestAddress, tg.Timeout = "other", 100*time.Millisecond
			tg.RequestMetaData = MetaData("CalcRequest", Field{Name: "A", Type: ua.TypeIDInt32}, Field{Name: "B", Type: ua.TypeIDInt32})
			rejected := func() uint64 {
				return actCounters(resp, mustID(t, resp, KindConnection, Root, "Responder")).ActionRequestsRejected
			}
			before := rejected()
			_, err = req.CallAction(context.Background(), tg, int32s(1, 2))
			require.ErrorIs(t, err, ErrActionTimeout)
			require.Equal(t, n, calls.Load())
			require.Greater(t, rejected(), before)
			// The writer is that of its queue only.
			resp.lock()
			c := resp.conns[0]
			require.NotNil(t, actionWriter(c, brokerAuth{resource: "wg"}, 100))
			require.Nil(t, actionWriter(c, brokerAuth{resource: "w"}, 100))
			require.Nil(t, actionWriter(c, brokerAuth{resource: "wg"}, 101))
			gen := c.gen
			resp.unlock()
			_, err = resp.actionTransport(context.Background(), c, gen, brokerAuth{resource: "closed"}, "")
			require.ErrorIs(t, err, ua.StatusBadNotConnected)
			// A response to the queue of the Responder is for nobody.
			resp.receiveAction(c, gen, encJSON, &transport.Message{Topic: queue, Payload: []byte(`{"MessageId":"z","MessageType":"ua-action-response","PublisherId":"1","Messages":[{"DataSetWriterId":100,"ActionTargetId":1,"RequestId":1,"ActionState":0,"Payload":{}}]}`)},
				&addressReceiver{auth: brokerAuth{resource: "wg"}}, false)
		})
	}
}

// failingConn fails to send once n messages are sent, and to subscribe.
type failingConn struct {
	idleConn
	n int
}

func (c *failingConn) Send(context.Context, []byte, transport.PublishOptions) error {
	if c.n--; c.n < 0 {
		return errIdle
	}
	return nil
}

func TestFailingConn(t *testing.T) {
	t.Parallel()
	p, err := New(nil, WithRetryInterval(time.Hour))
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	e := &encoder{p: p, st: &sendStats{}, g: &writerGroup{dgramTS: &ua.DatagramWriterGroupTransportDataType{MessageRepeatCount: 3}}}
	require.True(t, e.send(ctx, &failingConn{n: 2}, nil, transport.PublishOptions{}), "a repetition that fails")
	require.Equal(t, uint64(2), e.st.nm)

	s := p.newTopicSubs(&connection{}, &failingConn{}, make(chan struct{}, 1), nil)
	want := map[string]byte{"a": 0}
	require.True(t, s.sync(ctx, want))
	require.True(t, s.sync(ctx, want))
	require.ErrorIs(t, s.c.err, errIdle)
	cancel()
	require.False(t, s.sync(ctx, want))
	s.close()
}

// TestKeyCredentialAttempt: the result of each attempt to open a transport with a
// KeyCredential, unless the runtime ended it, is that of its OnAttempt.
func TestKeyCredentialAttempt(t *testing.T) {
	t.Parallel()
	var got []error
	cred := KeyCredential{ResourceURI: "res", ProfileURI: ProfileMQTTUserName, EndpointURLs: []string{"mqtt://127.0.0.1:1"}, CredentialID: "user", Secret: "s3cret",
		OnAttempt: func(err error) { got = append(got, err); panic("recovered") }}
	p, err := New(NewConfiguration(nil, authConnection("res", "")), WithKeyCredentials(func(string) []KeyCredential { return []KeyCredential{cred} }),
		WithTransportConfig(func(_ *ua.PubSubConnectionDataType, cfg *transport.Config) { cfg.URL = "mqtt://127.0.0.1:1" }))
	require.NoError(t, err)
	p.lock()
	cfg, err := p.transportConfig(p.conns[0], "", "")
	p.unlock()
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	canceled, stop := context.WithCancel(context.Background())
	stop()
	_, err = p.open(canceled, cfg)
	require.Error(t, err)
	require.Empty(t, got)
	cfg.URL = "nosuch://broker"
	_, err = p.open(ctx, cfg)
	require.Error(t, err)
	require.Equal(t, []error{err}, got)
	cfg.attempt = nil
	_, err = p.open(ctx, cfg)
	require.Error(t, err)
	require.Len(t, got, 1)
}
