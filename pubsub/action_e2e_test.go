// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/stretchr/testify/require"

	imqtt "github.com/otfabric/go-opcua/internal/mqtt"
	"github.com/otfabric/go-opcua/internal/testutil/amqpbroker"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/mqttbroker"
	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/pubsub/transport"
	"github.com/otfabric/go-opcua/pubsub/uadp"
	"github.com/otfabric/go-opcua/ua"
)

// End-to-end PubSub Actions with the real transports.

func e2eCall(t *testing.T, resp, req *PubSub, tg ActionTarget) {
	t.Helper()
	waitRunning(t, resp, "Responder")
	waitRunning(t, req, "Requestor")
	waitResponder(t, resp)
	tg.RequestMetaData = MetaData("CalcRequest", Field{Name: "A", Type: ua.TypeIDInt32}, Field{Name: "B", Type: ua.TypeIDInt32})
	for i := int32(0); i < 3; i++ {
		res, err := req.CallAction(context.Background(), tg, int32s(i, 100))
		require.NoError(t, err)
		require.Equal(t, ua.StatusGood, res.Status)
		require.Equal(t, i+100, res.Outputs[0].Value())
	}
}

// waitResponder waits until the Responder listens for requests: a request
// sent before is lost on a broker (Part 14 §6.2.11.2.2: the Requestor needs
// its own timeout). It waits for every writer group with an Action writer:
// each group of a secured Responder fetches its keys on its own goroutine and
// is Operational only then, so one group says nothing about another, and a
// request for a writer of a group that is not Operational yet is not one for
// the Responder (it is dropped before any writer considers it).
func waitResponder(t *testing.T, p *PubSub) {
	t.Helper()
	require.Eventually(t, func() bool {
		p.lock()
		defer p.unlock()
		c := p.conns[0]
		if len(c.subscribed) == 0 || len(c.wgs) == 0 || c.wgs[0].state != ua.PubSubStateOperational {
			return false
		}
		for _, g := range c.wgs {
			for _, w := range g.writers {
				if g.enabled && w.isAction() && w.enabled && (g.state != ua.PubSubStateOperational || !w.running) {
					return false
				}
			}
		}
		return true
	}, 5*time.Second, time.Millisecond)
}

func TestE2EActionUDP(t *testing.T) {
	t.Parallel()
	respURL := fmt.Sprintf("opc.udp://127.0.0.1:%d", freeUDPPort(t))
	reqURL := fmt.Sprintf("opc.udp://127.0.0.1:%d", freeUDPPort(t))
	for _, secured := range []bool{false, true} {
		t.Run(fmt.Sprint("secured=", secured), func(t *testing.T) {
			mode := ua.MessageSecurityModeNone
			var opts []Option
			if secured {
				mode = ua.MessageSecurityModeSignAndEncrypt
				ks := regressKeys(t, "sg")
				opts = append(opts, WithKeySource("sg", regressSource(t, ks, "sg")))
			}
			rcfg := responderConfig(respURL, 50*time.Millisecond, mode)
			rcfg.Connections[0] = AttachWriterGroups(UDPConnection("Responder", respURL, uint16(1)), rcfg.Connections[0].WriterGroups...)
			resp := startReal(t, rcfg, append(opts, WithActionHandler("Calc", 1, addHandler))...)
			req := startReal(t, NewConfiguration(nil, UDPConnection("Requestor", reqURL, uint16(2))), opts...)
			tg := calcTarget()
			tg.RequestAddress = respURL
			tg.ResendInterval = 50 * time.Millisecond
			if secured {
				tg.SecurityMode, tg.SecurityGroupID = mode, "sg"
			}
			e2eCall(t, resp, req, tg)
			// The Idle acknowledgements are confirmed: the calls end.
			require.Eventually(t, func() bool {
				req.lock()
				defer req.unlock()
				return len(req.conns[0].act.calls) == 0 && len(req.conns[0].act.listen) == 0
			}, 5*time.Second, 5*time.Millisecond)
			require.NoError(t, resp.Close())
			require.NoError(t, req.Close())
		})
	}
}

// A Requestor with the address of UDP unicast, 'localhost' (§7.3.2.3), without a
// ResponseAddress: it gives the IP address it sends from and the port it
// receives on.
func TestE2EActionUDPLocalhost(t *testing.T) {
	t.Parallel()
	respURL := fmt.Sprintf("opc.udp://127.0.0.1:%d", freeUDPPort(t))
	port := freeUDPPort(t)
	rcfg := responderConfig(respURL, 50*time.Millisecond, ua.MessageSecurityModeNone)
	rcfg.Connections[0] = AttachWriterGroups(UDPConnection("Responder", respURL, uint16(1)), rcfg.Connections[0].WriterGroups...)
	resp := startReal(t, rcfg, WithActionHandler("Calc", 1, addHandler))
	req := startReal(t, NewConfiguration(nil, UDPConnection("Requestor", fmt.Sprintf("opc.udp://localhost:%d", port), uint16(2))))
	tg := calcTarget()
	tg.RequestAddress = respURL
	e2eCall(t, resp, req, tg)
	// Also with 'localhost' in the ResponseAddress, from this host.
	tg.ResponseAddress = fmt.Sprintf("opc.udp://localhost:%d", port)
	e2eCall(t, resp, req, tg)

	tg.ResponseAddress, tg.RequestAddress = "", "opc.mem://x"
	_, err := req.CallAction(context.Background(), tg, nil)
	require.ErrorContains(t, err, "is not an opc.udp:// URL")
}

func TestUnicastAddress(t *testing.T) {
	t.Parallel()
	a, err := unicastAddress(context.Background(), "opc.udp://localhost:4841", "opc.udp://localhost")
	require.NoError(t, err)
	require.Contains(t, []string{"opc.udp://127.0.0.1:4841", "opc.udp://[::1]:4841"}, a)
	a, err = unicastAddress(context.Background(), "opc.udp://localhost", "opc.udp://127.0.0.1:1")
	require.NoError(t, err)
	require.Equal(t, "opc.udp://127.0.0.1:4840", a)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = unicastAddress(ctx, "opc.udp://localhost", "opc.udp://127.0.0.1:1")
	require.ErrorIs(t, err, context.Canceled)
}

// §7.3.2.3: "If the ResponseAddress is not provided, the sender IP address and
// port of the ActionRequest is used".
func TestActionUDPSenderAddress(t *testing.T) {
	t.Parallel()
	url := fmt.Sprintf("opc.udp://127.0.0.1:%d", freeUDPPort(t))
	cfg := responderConfig(url, 50*time.Millisecond, ua.MessageSecurityModeNone)
	cfg.Connections[0] = AttachWriterGroups(UDPConnection("Responder", url, uint16(1)), cfg.Connections[0].WriterGroups...)
	resp := startReal(t, cfg, WithActionHandler("Calc", 1, addHandler))
	waitResponder(t, resp)
	to, err := net.ResolveUDPAddr("udp", strings.TrimPrefix(url, "opc.udp://"))
	require.NoError(t, err)
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = conn.Close() })
	_, err = conn.WriteTo(rawRequest(t, 1, 1, 1, ua.ActionStateExecuting, "corr", 2, 3), to)
	require.NoError(t, err)
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(10*time.Second)))
	buf := make([]byte, 65536)
	for {
		n, err := conn.Read(buf)
		require.NoError(t, err)
		nm, err := uadp.Decode(buf[:n], nil)
		require.NoError(t, err)
		require.NotNil(t, nm.Action)
		require.Equal(t, message.ActionResponse, nm.Action.Type)
		if nm.Messages[0].ActionState == ua.ActionStateDone {
			require.Equal(t, int32(5), nm.Messages[0].Fields[0].Value.Value.Value())
			return
		}
	}
}

func TestE2EActionMQTT(t *testing.T) {
	t.Parallel()
	b := mqttbroker.New(mqttbroker.Options{})
	require.NoError(t, b.Start())
	cleanup.Register(t, b.Close)
	for _, m := range []MessageMapping{MappingJSON, MappingUADP} {
		t.Run(fmt.Sprint(m), func(t *testing.T) {
			t.Parallel()
			queue := ActionRequestTopic(fmt.Sprintf("e2e%d", m), m, "1", "Actions")
			rcfg, qcfg := brokerActionPair(MQTTConnection("Responder", b.URL(), uint16(1), m), MQTTConnection("Requestor", b.URL(), uint16(2), m), m, queue)
			resp := startReal(t, rcfg, WithActionHandler("Calc", 1, addHandler))
			req := startReal(t, qcfg)
			tg := calcTarget()
			tg.RequestAddress = queue
			e2eCall(t, resp, req, tg)
		})
	}
}

func TestE2EActionMQTT5(t *testing.T) {
	t.Parallel()
	for _, compression := range []string{"none", "gzip"} {
		t.Run(compression, func(t *testing.T) {
			t.Parallel()
			// The content types of the requests and responses on the wire:
			// with JsonCompression gzip both sides compress (Part 14
			// §7.3.4.9.1).
			var mu sync.Mutex
			types := map[string]bool{}
			b := mqttbroker.New(mqttbroker.Options{OnPublish: func(_ string, p *imqtt.Publish) {
				if p.Props.ContentType != nil {
					mu.Lock()
					types[*p.Props.ContentType] = true
					mu.Unlock()
				}
			}})
			require.NoError(t, b.Start())
			cleanup.Register(t, b.Close)
			queue := ActionRequestTopic("e2e5"+compression, MappingJSON, "1", "Actions")
			conn := func(name string, id uint16) *ua.PubSubConnectionDataType {
				return SetJSONCompression(SetMQTTVersion(MQTTConnection(name, b.URL(), id, MappingJSON), MQTTVersion5), compression)
			}
			rcfg, qcfg := brokerActionPair(conn("Responder", 1), conn("Requestor", 2), MappingJSON, queue)
			resp := startReal(t, rcfg, WithActionHandler("Calc", 1, addHandler), WithActionResponseTopics("e2e5"+compression+"/replies/+"))
			req := startReal(t, qcfg)
			tg := calcTarget()
			tg.RequestAddress = queue
			tg.ResponseAddress = "e2e5" + compression + "/replies/requestor-2"
			e2eCall(t, resp, req, tg)
			want := transport.ContentTypeJSON
			if compression == "gzip" {
				want = transport.ContentTypeJSONGzip
			}
			mu.Lock()
			defer mu.Unlock()
			require.Equal(t, map[string]bool{want: true}, types)
		})
	}
}

// TestActionResponseTopicsDefault: without WithActionResponseTopics a Responder
// answers at the action-response topic of the request queue only. A request with
// another ResponseAddress is rejected before its Action runs.
func TestActionResponseTopicsDefault(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	topics := map[string]int{}
	b := mqttbroker.New(mqttbroker.Options{OnPublish: func(_ string, p *imqtt.Publish) {
		mu.Lock()
		defer mu.Unlock()
		topics[p.Topic]++
	}})
	require.NoError(t, b.Start())
	cleanup.Register(t, b.Close)
	queue := ActionRequestTopic("rd", MappingJSON, "1", "Actions")
	rcfg, qcfg := brokerActionPair(MQTTConnection("Responder", b.URL(), uint16(1), MappingJSON), MQTTConnection("Requestor", b.URL(), uint16(2), MappingJSON), MappingJSON, queue)
	var calls atomic.Int32
	resp := startReal(t, rcfg, WithActionHandler("Calc", 1, func(ctx context.Context, in []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		calls.Add(1)
		return addHandler(ctx, in)
	}))
	req := startReal(t, qcfg)
	tg := calcTarget()
	tg.RequestAddress = queue
	e2eCall(t, resp, req, tg)
	n := calls.Load()
	require.NotZero(t, n)

	conn := mustID(t, resp, KindConnection, Root, "Responder")
	tg.RequestMetaData = MetaData("CalcRequest", Field{Name: "A", Type: ua.TypeIDInt32}, Field{Name: "B", Type: ua.TypeIDInt32})
	tg.ResponseAddress, tg.Timeout = "replies/2", time.Minute
	ctx, cancel := context.WithCancel(context.Background())
	called := make(chan error, 1)
	go func() {
		_, err := req.CallAction(ctx, tg, int32s(1, 2))
		called <- err
	}()
	require.Eventually(t, func() bool { return actCounters(resp, conn).ActionRequestsRejected == 1 }, 30*time.Second, time.Millisecond)
	cancel()
	require.Error(t, <-called)
	require.Equal(t, n, calls.Load(), "the Action of a refused request does not run")
	mu.Lock()
	defer mu.Unlock()
	require.Zero(t, topics["replies/2"])
}

// TestActionResponseTopics: a Responder answers at no topic of its own, at none that
// begins with $, and with WithActionResponseTopics at no other one than those and
// the action-response topic of the request queue.
func TestActionResponseTopics(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	topics := map[string]int{}
	b := mqttbroker.New(mqttbroker.Options{OnPublish: func(_ string, p *imqtt.Publish) {
		mu.Lock()
		defer mu.Unlock()
		topics[p.Topic]++
	}})
	require.NoError(t, b.Start())
	cleanup.Register(t, b.Close)
	queue := ActionRequestTopic("rt", MappingJSON, "1", "Actions")
	rcfg, qcfg := brokerActionPair(MQTTConnection("Responder", b.URL(), uint16(1), MappingJSON), MQTTConnection("Requestor", b.URL(), uint16(2), MappingJSON), MappingJSON, queue)
	pds := PublishedDataItems("Data", Var("a", nodeA, ua.TypeIDInt32))
	rcfg.PublishedDataSets = append(rcfg.PublishedDataSets, pds)
	other := AttachWriterGroups(MQTTConnection("Data", b.URL(), uint16(3), MappingJSON),
		JSONWriterGroup("Data", 20, time.Hour, "rt/data", SetWriterQueue(DataSetWriter("Data", 1, "Data"), "rt/own", "rt/meta")))
	rcfg.Connections = append(rcfg.Connections, other,
		// The topics of another broker are not those of this one.
		AttachWriterGroups(MQTTConnection("Elsewhere", "mqtt://127.0.0.1:1", uint16(4), MappingJSON),
			JSONWriterGroup("Data", 21, time.Hour, "replies/elsewhere")))
	resp := startReal(t, rcfg, WithActionHandler("Calc", 1, addHandler),
		WithActionResponseTopics("replies/+", "rt/#", "$SYS/#"))
	req := startReal(t, qcfg)
	tg := calcTarget()
	tg.RequestAddress = queue
	for _, address := range []string{"", ActionResponseTopic("rt", MappingJSON, "1", "Actions"), "replies/2", "replies/elsewhere"} {
		tg.ResponseAddress = address
		e2eCall(t, resp, req, tg)
	}

	conn := mustID(t, resp, KindConnection, Root, "Responder")
	tg.RequestMetaData = MetaData("CalcRequest", Field{Name: "A", Type: ua.TypeIDInt32}, Field{Name: "B", Type: ua.TypeIDInt32})
	tg.Timeout = time.Minute
	refused := []string{"rt/data", "rt/own", "rt/meta", "rt/json/action-responder/1", queue, "$SYS/x", "elsewhere"}
	for i, address := range refused {
		mu.Lock()
		before := topics[address]
		mu.Unlock()
		tg.ResponseAddress = address
		// The call waits until the Responder has refused the request, however long
		// that takes.
		ctx, cancel := context.WithCancel(context.Background())
		called := make(chan error, 1)
		go func() {
			_, err := req.CallAction(ctx, tg, int32s(1, 2))
			called <- err
		}()
		require.Eventually(t, func() bool { return actCounters(resp, conn).ActionRequestsRejected == uint64(i+1) }, 30*time.Second, time.Millisecond, address)
		cancel()
		require.Error(t, <-called, address)
		mu.Lock()
		if address == queue {
			before++ // the request
		}
		require.Equal(t, before, topics[address], address)
		mu.Unlock()
	}

	// Without the option and without filters no other topic, with "#" any other one
	// but those that begin with $.
	m := &transport.Message{Topic: queue}
	c := &connection{broker: true}
	for _, tc := range []struct {
		opts []Option
		ok   bool
	}{{nil, false}, {[]Option{WithActionResponseTopics()}, false}, {[]Option{WithActionResponseTopics("#")}, true}} {
		p := &PubSub{log: callback.NewLogger(slog.New(slog.DiscardHandler))}
		for _, o := range tc.opts {
			o(&p.opts)
		}
		_, ok := p.replyAddress(c, encJSON, &message.NetworkMessage{Action: &message.ActionHeader{ResponseAddress: "elsewhere"}}, m)
		require.Equal(t, tc.ok, ok)
		_, ok = p.replyAddress(c, encJSON, &message.NetworkMessage{Action: &message.ActionHeader{ResponseAddress: "$SYS/x"}}, m)
		require.False(t, ok)
		to, ok := p.replyAddress(c, encJSON, &message.NetworkMessage{Action: &message.ActionHeader{}}, m)
		require.True(t, ok)
		require.Equal(t, defaultResponseTopic(queue), to.topic)
	}
}

func TestE2EActionAMQP(t *testing.T) {
	t.Parallel()
	b := startAMQPBroker(t, amqpbroker.Options{})
	for _, m := range []MessageMapping{MappingJSON, MappingUADP} {
		t.Run(fmt.Sprint(m), func(t *testing.T) {
			t.Parallel()
			queue := fmt.Sprintf("/queues/calc.%d/action-request/1", m)
			rcfg, qcfg := brokerActionPair(AMQPConnection("Responder", b.URL(), uint16(1), m), AMQPConnection("Requestor", b.URL(), uint16(2), m), m, queue)
			resp := startReal(t, rcfg, WithActionHandler("Calc", 1, addHandler))
			req := startReal(t, qcfg)
			tg := calcTarget()
			tg.RequestAddress = queue
			e2eCall(t, resp, req, tg)
		})
	}
}

// brokerActionPair returns the configurations of a Responder (writer group
// "Actions" with the request queue) and a Requestor on broker connections.
func brokerActionPair(rc, qc *ua.PubSubConnectionDataType, m MessageMapping, queue string) (resp, req *ua.PubSubConfigurationDataType) {
	var g *ua.WriterGroupDataType
	if m == MappingJSON {
		g = JSONWriterGroup("Actions", 10, 0, queue, DataSetWriter("CalcWriter", 100, "Calc"))
	} else {
		g = WriterGroup("Actions", 10, 0, DataSetWriter("CalcWriter", 100, "Calc"))
		g.TransportSettings = ua.NewExtensionObject(&ua.BrokerWriterGroupTransportDataType{QueueName: queue,
			RequestedDeliveryGuarantee: ua.BrokerTransportQoSAtLeastOnce})
	}
	return NewConfiguration([]*ua.PublishedDataSetDataType{actionPDS()}, AttachWriterGroups(rc, g)), NewConfiguration(nil, qc)
}
