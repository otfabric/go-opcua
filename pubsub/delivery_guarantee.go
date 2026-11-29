// SPDX-License-Identifier: MIT

package pubsub

import (
	"fmt"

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
// settles and then the receiver settles" (Annex B.3.5). It is nil for another.
func guaranteeError(c *connection, q ua.BrokerTransportQoS) error {
	if q != ua.BrokerTransportQoSExactlyOnce {
		return nil
	}
	if scheme, _ := transport.Scheme(c.url); scheme == "amqp" || scheme == "amqps" {
		return fmt.Errorf("pubsub: the RequestedDeliveryGuarantee ExactlyOnce cannot be applied on %s (Part 14 Annex B.3.5): %w", scheme, ua.StatusBadNotSupported)
	}
	return nil
}

func (g *writerGroup) guaranteeError() error {
	if g.brokerTS == nil {
		return nil
	}
	return guaranteeError(g.conn, g.brokerTS.RequestedDeliveryGuarantee)
}

func (w *dataSetWriter) guaranteeError() error {
	if w.brokerTS == nil {
		return nil
	}
	return guaranteeError(w.group.conn, w.brokerTS.RequestedDeliveryGuarantee)
}

func (r *dataSetReader) guaranteeError() error {
	if r.brokerTS == nil {
		return nil
	}
	return guaranteeError(r.group.conn, r.brokerTS.RequestedDeliveryGuarantee)
}
