// SPDX-License-Identifier: MIT

package fxserver

import (
	"fmt"
	"slices"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
)

// publisherQosSupported checks the QoS that the WriterGroup of the
// DataSetWriter of the CommunicationLinks l of the endpoint e requests in
// cfg against the SupportedQos of the PublisherCapabilities that apply to e
// (Part 81 §6.2.4.3.9.2: a communication configuration that exceeds the
// PublisherCapabilities of the AutomationComponent, FunctionalEntities or
// OutputData is Bad_ConfigurationError). checkLinks has checked l against
// cfg.
//
// For UDP-UADP the QosCategory and DatagramQos of a WriterGroup are in its
// DatagramWriterGroupTransport2DataType (Part 81 E.6.2, Part 14
// §6.4.1.3.9); other TransportSettings carry none. An empty QosCategory
// "indicates that QoS is not configured via PubSubConfiguration" (Part 81
// §10.40) and needs no capability: library interpretation.
func (c *Connections) publisherQosSupported(ac *automationComponent, e *endpoint, cfg *ua.PubSubConfiguration2DataType, l *uafx.PubSubCommunicationLinkConfiguration) bool {
	r := l.DataSetWriterRef
	if r == nil || r.ConfigurationMask == 0 {
		return true
	}
	ts, _ := eoBody(cfg.Connections[r.ConnectionIndex].WriterGroups[r.GroupIndex].TransportSettings).(*ua.DatagramWriterGroupTransport2DataType)
	if ts == nil || ts.QosCategory == "" {
		return true
	}
	for _, caps := range c.publisherCapabilities(ac, e) {
		if !c.supportsQos(caps, ts.QosCategory, ts.DatagramQos) {
			return false
		}
	}
	return true
}

// publisherCapabilities returns the PublisherCapabilities Objects that apply
// to a Connection of the endpoint e, nil where there is none: those of the
// AutomationComponent (Part 81 §6.2.2), of the FunctionalEntity of e and the
// FunctionalEntities it is a SubFunctionalEntity of (§6.4.2: they "also
// apply to all sub-FunctionalEntities"), of a SubFunctionalEntity of it and
// of an OutputData when the Connection publishes Variables of that OutputData
// (§6.4.2, §6.4.5).
func (c *Connections) publisherCapabilities(ac *automationComponent, e *endpoint) []*ua.NodeID {
	out := []*ua.NodeID{c.childID(ac.id, "PublisherCapabilities")}
	for _, fe := range c.functionalEntities(ac) {
		if !fe.Equal(e.fe) && slices.ContainsFunc(c.feScope(fe), e.fe.Equal) {
			out = append(out, c.childID(fe, "PublisherCapabilities"))
		}
	}
	for _, fe := range c.feScope(e.fe) {
		data := c.childID(fe, "OutputData")
		vars := map[string]bool{}
		c.below(data, vars)
		used := slices.ContainsFunc(e.outputs, func(v *ua.NodeID) bool { return vars[v.String()] })
		if used || fe.Equal(e.fe) {
			out = append(out, c.childID(fe, "PublisherCapabilities"))
		}
		if used {
			out = append(out, c.childID(data, "PublisherCapabilities"))
		}
	}
	return out
}

// supportsQos reports whether the SupportedQos of the PublisherCapabilities
// caps has an entry for the QosCategory category with the DatagramQos qos
// (Part 81 §6.2.7, §10.40). Without the Object, the Variable or an array
// value there is no restriction ("If this capability is not present, it
// indicates that no restrictions are defined by this instance", §6.2.7).
//
// Library interpretation: an entry matches when its QosCategory is category
// and each element of qos is one of its DatagramQos; an entry that does not
// decode as a PublisherQosDataType matches nothing.
func (c *Connections) supportsQos(caps *ua.NodeID, category string, qos []*ua.ExtensionObject) bool {
	eos, ok := val(c.value(c.childID(caps, "SupportedQos"))).([]*ua.ExtensionObject)
	if !ok {
		return true
	}
	idx := uafx.NamespaceIndexes{Data: c.ns.Data, AC: c.ns.AC, CM: c.ns.CM}
	for _, eo := range eos {
		s, _ := uafx.DecodeStructure(eo, idx)
		q, ok := s.(*uafx.PublisherQos)
		if !ok || q.QosCategory != category {
			continue
		}
		have := map[string]bool{}
		for _, d := range q.DatagramQos {
			have[qosKey(d)] = true
		}
		if !slices.ContainsFunc(qos, func(d *ua.ExtensionObject) bool { return !have[qosKey(d)] }) {
			return true
		}
	}
	return false
}

// qosKey identifies an element of a DatagramQos by its type and fields.
func qosKey(eo *ua.ExtensionObject) string {
	v := eoBody(eo)
	return fmt.Sprintf("%T%+v", v, v)
}

// eoBody returns the decoded body of eo, nil for none.
func eoBody(eo *ua.ExtensionObject) any {
	if eo == nil {
		return nil
	}
	return eo.Value
}
