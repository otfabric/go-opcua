// SPDX-License-Identifier: MIT

package fxserver

import (
	"slices"

	"github.com/otfabric/go-opcua/internal/qos"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
)

// qosSide is the publishing or the subscribing side of an endpoint: where its
// QoS and the capabilities for it are.
type qosSide struct {
	direction qos.Direction
	// capabilities and data are the names of the capabilities Objects and
	// of the folder of the FunctionalEntity that can have one.
	capabilities, data string
	// variables are the Variables of the endpoint in data.
	variables []*ua.NodeID
}

// qosSupported checks the QoS that the WriterGroup of the DataSetWriter and
// the DataSetReader of the CommunicationLinks l of the endpoint e request in
// cfg against the SupportedQos of the PublisherCapabilities and the
// SubscriberCapabilities that apply to e (Part 81 §6.2.4.3.9.2: a
// communication configuration that exceeds the PublisherCapabilities or
// SubscriberCapabilities of the AutomationComponent, FunctionalEntities or
// Output-/InputData is Bad_ConfigurationError). checkLinks has checked l
// against cfg.
//
// For UDP-UADP the QosCategory and DatagramQos are in the
// DatagramWriterGroupTransport2DataType of a WriterGroup (Part 81 E.6.2, Part
// 14 §6.4.1.3.9) and in the DatagramDataSetReaderTransportDataType of a
// DataSetReader (Part 81 E.6.5, Part 14 §6.4.1.6.5); other TransportSettings
// of them carry none, and a ReaderGroup has none (Part 14 §6.4.1.4).
func (c *Connections) qosSupported(ac *automationComponent, e *endpoint, cfg *ua.PubSubConfiguration2DataType, l *uafx.PubSubCommunicationLinkConfiguration) bool {
	if r := l.DataSetWriterRef; r != nil && r.ConfigurationMask != 0 {
		ts, ok := eoBody(cfg.Connections[r.ConnectionIndex].WriterGroups[r.GroupIndex].TransportSettings).(*ua.DatagramWriterGroupTransport2DataType)
		if ok && !c.qosWithin(ac, e, qosSide{qos.Transmit, "PublisherCapabilities", "OutputData", e.outputs}, ts.QosCategory, ts.DatagramQos) {
			return false
		}
	}
	if r := l.DataSetReaderRef; r != nil && r.ConfigurationMask != 0 {
		ts, ok := eoBody(readerAt(cfg, r).TransportSettings).(*ua.DatagramDataSetReaderTransportDataType)
		if ok && !c.qosWithin(ac, e, qosSide{qos.Receive, "SubscriberCapabilities", "InputData", e.inputs}, ts.QosCategory, ts.DatagramQos) {
			return false
		}
	}
	return true
}

// qosWithin reports whether the capabilities for the side s of the endpoint e
// allow a QoS.
//
// An empty QosCategory "indicates that QoS is not configured via
// PubSubConfiguration" (Part 81 §10.40, §10.48) and needs no capability:
// library interpretation. These are capability checks only: whether the
// runtime can provide a QoS, and what is malformed, is for the validation of
// the PubSub runtime.
func (c *Connections) qosWithin(ac *automationComponent, e *endpoint, s qosSide, category string, datagramQos []*ua.ExtensionObject) bool {
	want, err := qos.Parse(category, datagramQos, s.direction)
	if err != nil || want.Category == "" {
		return true
	}
	for _, caps := range c.qosCapabilities(ac, e, s) {
		if !c.supportsQos(caps, s.direction, want) {
			return false
		}
	}
	return true
}

// qosCapabilities returns the PublisherCapabilities or SubscriberCapabilities
// Objects that apply to the side s of a Connection of the endpoint e, nil
// where there is none: those of the AutomationComponent (Part 81 §6.2.2), of
// the FunctionalEntity of e and the FunctionalEntities it is a
// SubFunctionalEntity of (§6.4.2: they "also apply to all
// sub-FunctionalEntities"), of a SubFunctionalEntity of it and of an
// OutputData or InputData when the Connection publishes or receives Variables
// of that OutputData or InputData (§6.4.2, §6.4.4, §6.4.5).
func (c *Connections) qosCapabilities(ac *automationComponent, e *endpoint, s qosSide) []*ua.NodeID {
	out := []*ua.NodeID{c.childID(ac.id, s.capabilities)}
	for _, fe := range c.functionalEntities(ac) {
		if !fe.Equal(e.fe) && slices.ContainsFunc(c.feScope(fe), e.fe.Equal) {
			out = append(out, c.childID(fe, s.capabilities))
		}
	}
	for _, fe := range c.feScope(e.fe) {
		data := c.childID(fe, s.data)
		vars := map[string]bool{}
		c.below(data, vars)
		used := slices.ContainsFunc(s.variables, func(v *ua.NodeID) bool { return vars[v.String()] })
		if used || fe.Equal(e.fe) {
			out = append(out, c.childID(fe, s.capabilities))
		}
		if used {
			out = append(out, c.childID(data, s.capabilities))
		}
	}
	return out
}

// supportsQos reports whether the SupportedQos of the capabilities caps allows
// the QoS want (Part 81 §6.2.7, §10.40, §6.2.8, §10.48). Without the Object or
// the Variable there is no restriction ("If this capability is not present,
// it indicates that no restrictions are defined by this instance", §6.2.7;
// "... it indicates no restrictions are defined by this instance", §6.2.8).
//
// Library interpretation, as Part 81 defines neither a comparison nor what a
// value that cannot be read means: a null value is an empty array (Part 6
// §5.1.11), which has no entry and so allows no QoS; a Variable that does
// not read as an array of well-formed PublisherQosDataTypes, or
// SubscriberQosDataTypes for the direction Receive (no Good StatusCode,
// another type, an element that is null, does not decode or breaks §10.40,
// §10.48 or Part 14 Table 118) allows none either, whatever its other
// elements are, and is never taken for a missing one. An entry matches when
// it has what want asks for (qos.Settings.Within).
func (c *Connections) supportsQos(caps *ua.NodeID, d qos.Direction, want qos.Settings) bool {
	v := c.childID(caps, "SupportedQos")
	if v == nil {
		return true
	}
	entries, ok := c.supportedQos(v, d)
	return ok && slices.ContainsFunc(entries, want.Within)
}

// supportedQos reads the SupportedQos Variable v of the direction d; ok is
// false when it cannot be read as one.
func (c *Connections) supportedQos(v *ua.NodeID, d qos.Direction) (entries []qos.Settings, ok bool) {
	node := c.node(v)
	if node == nil {
		return nil, false
	}
	dv := node.Value()
	if dv == nil || dv.Status.Uint32()>>30 != 0 {
		return nil, false
	}
	var eos []*ua.ExtensionObject
	switch x := val(dv.Value).(type) {
	case nil:
	case []*ua.ExtensionObject:
		eos = x
	default:
		return nil, false
	}
	idx := uafx.NamespaceIndexes{Data: c.ns.Data, AC: c.ns.AC, CM: c.ns.CM}
	for _, eo := range eos {
		e, ok := qosEntry(eo, idx, d)
		if !ok {
			return nil, false
		}
		entries = append(entries, e)
	}
	return entries, true
}

// qosEntry reads an entry of a SupportedQos: a PublisherQosDataType for the
// direction Transmit, a SubscriberQosDataType for Receive.
func qosEntry(eo *ua.ExtensionObject, idx uafx.NamespaceIndexes, d qos.Direction) (qos.Settings, bool) {
	var category string
	var datagramQos []*ua.ExtensionObject
	s, _ := uafx.DecodeStructure(eo, idx)
	switch q := s.(type) {
	case *uafx.PublisherQos:
		if d != qos.Transmit {
			return qos.Settings{}, false
		}
		category, datagramQos = q.QosCategory, q.DatagramQos
	case *uafx.SubscriberQos:
		if d != qos.Receive {
			return qos.Settings{}, false
		}
		category, datagramQos = q.QosCategory, q.DatagramQos
	default:
		return qos.Settings{}, false
	}
	e, err := qos.Parse(category, datagramQos, d)
	return e, err == nil
}

// eoBody returns the decoded body of eo, nil for none.
func eoBody(eo *ua.ExtensionObject) any {
	if eo == nil {
		return nil
	}
	return eo.Value
}
