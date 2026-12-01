// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/otfabric/go-opcua/pubsub/transport"
	"github.com/otfabric/go-opcua/ua"
)

// checkGuarantee checks that a RequestedDeliveryGuarantee is one of Part 14
// Table 141. path is the path of the TransportSettings.
func checkGuarantee(path string, q ua.BrokerTransportQoS) error {
	if q < ua.BrokerTransportQoSNotSpecified || q > ua.BrokerTransportQoSExactlyOnce {
		return configErr(path+".RequestedDeliveryGuarantee", "%d is not a BrokerTransportQualityOfService", q)
	}
	return nil
}

// checkSpecified is checkGuarantee for a WriterGroup or a DataSetReader: "The
// value NotSpecified is not allowed on the WriterGroup" (Part 14 §6.4.2.3.4) and
// "on the DataSetReader" (§6.4.2.6.4), which have no parent to take it from.
func checkSpecified(path string, q ua.BrokerTransportQoS) error {
	if q == ua.BrokerTransportQoSNotSpecified {
		return configErr(path+".RequestedDeliveryGuarantee", "NotSpecified is not allowed")
	}
	return checkGuarantee(path, q)
}

func checkBrokerWriterGroup(path string, v *ua.BrokerWriterGroupTransportDataType) error {
	return checkSpecified(path, v.RequestedDeliveryGuarantee)
}

// checkBrokerWriter checks the broker TransportSettings of a DataSetWriter:
// "Overriding the WriterGroup setting is only valid if the DataSetWriter also
// overrides the QueueName" (Part 14 §6.4.2.5.4).
func checkBrokerWriter(path string, v *ua.BrokerDataSetWriterTransportDataType) error {
	if v.QueueName == "" && v.RequestedDeliveryGuarantee != ua.BrokerTransportQoSNotSpecified {
		return configErr(path+".RequestedDeliveryGuarantee", "that of the WriterGroup is only overridden with a QueueName")
	}
	return checkGuarantee(path, v.RequestedDeliveryGuarantee)
}

func checkBrokerReader(path string, v *ua.BrokerDataSetReaderTransportDataType) error {
	return checkSpecified(path, v.RequestedDeliveryGuarantee)
}

// guaranteeError returns why a component is in the Error state for its
// RequestedDeliveryGuarantee: "If the selected delivery guarantee cannot be
// applied, the WriterGroup shall set the state to Error" (Part 14 §6.4.2.3.4;
// §6.4.2.5.4 for a DataSetWriter, §6.4.2.6.4 for a DataSetReader). The AMQP
// transport does not have ExactlyOnce: "messages are received, the sender
// settles and then the receiver settles" (Annex B.3.5), and an MQTT broker may
// have a Maximum QoS, or grant a subscription a lower QoS than requested. tc is
// the transport of the component, nil while it is not open, qos what it needs and
// topic the queue it subscribes to, if it does. It is nil for another. p.mu is
// held.
func guaranteeError(c *connection, tc transport.Connection, q ua.BrokerTransportQoS, qos byte, topic string) error {
	if q == ua.BrokerTransportQoSExactlyOnce {
		if scheme, _ := transport.Scheme(c.url); scheme == "amqp" || scheme == "amqps" {
			return fmt.Errorf("pubsub: the RequestedDeliveryGuarantee ExactlyOnce cannot be applied on %s (Part 14 Annex B.3.5): %w", scheme, ua.StatusBadNotSupported)
		}
	}
	l := limiter(tc)
	if l == nil || qos == 0 {
		return nil
	}
	limit := l.MaximumQoS()
	if topic != "" {
		limit = min(limit, l.GrantedQoS(topic))
	}
	if qos > limit {
		return fmt.Errorf("pubsub: the delivery guarantee cannot be applied: it needs QoS %d, the broker has QoS %d: %w", qos, limit, ua.StatusBadNotSupported)
	}
	return nil
}

// guaranteeError is that of the group. The queue of an Action is also that of its
// requests, which are subscribed to with AtLeastOnce or better (Table 85).
func (g *writerGroup) guaranteeError() error {
	if g.brokerTS == nil {
		return nil
	}
	q := g.brokerTS.RequestedDeliveryGuarantee
	qos, topic := qosOf(q, 0), ""
	if slices.ContainsFunc(g.writers, (*dataSetWriter).isAction) {
		qos, topic = max(qos, 1), g.brokerTS.QueueName
	}
	return guaranteeError(g.conn, g.conn.linkTC(g.auth), q, qos, topic)
}

func (w *dataSetWriter) guaranteeError() error {
	if w.brokerTS == nil {
		return nil
	}
	q := w.brokerTS.RequestedDeliveryGuarantee
	return guaranteeError(w.group.conn, w.tc(), q, qosOf(q, 0), "")
}

func (r *dataSetReader) guaranteeError() error {
	if r.brokerTS == nil {
		return nil
	}
	c, q := r.group.conn, r.brokerTS.RequestedDeliveryGuarantee
	return guaranteeError(c, c.linkTC(r.auth), q, qosOf(q, 0), r.brokerTS.QueueName)
}

// metaDataQoS is the QoS of the retained DataSetMetaData messages: at least once,
// if the broker has it. It is the choice of the library; the components whose own
// guarantee the broker does not have are in the Error state.
func metaDataQoS(tc transport.Connection) byte {
	if l := limiter(tc); l != nil {
		return min(1, l.MaximumQoS())
	}
	return 1
}

// limitTicker returns the channel of the ticks at which the delivery guarantees
// of the components of tc are checked again (the broker of a new connection may
// have others), nil for a transport without limits.
func (p *PubSub) limitTicker(tc transport.Connection) (<-chan time.Time, func()) {
	if limiter(tc) == nil {
		return nil, func() {}
	}
	t := time.NewTicker(p.opts.retryInterval)
	return t.C, t.Stop
}

// checkLimits reconciles the components after a tick of limitTicker.
func (p *PubSub) checkLimits(ctx context.Context) {
	p.lock()
	defer p.unlock()
	if ctx.Err() == nil {
		p.reconcileLocked()
	}
}
