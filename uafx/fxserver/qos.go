// SPDX-License-Identifier: MIT

package fxserver

import (
	"slices"

	"github.com/otfabric/go-opcua/internal/qos"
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
// §10.40) and needs no capability: library interpretation. These are
// capability checks only: whether the runtime can provide a QoS, and what is
// malformed, is for the validation of the PubSub runtime.
func (c *Connections) publisherQosSupported(ac *automationComponent, e *endpoint, cfg *ua.PubSubConfiguration2DataType, l *uafx.PubSubCommunicationLinkConfiguration) bool {
	r := l.DataSetWriterRef
	if r == nil || r.ConfigurationMask == 0 {
		return true
	}
	ts, _ := eoBody(cfg.Connections[r.ConnectionIndex].WriterGroups[r.GroupIndex].TransportSettings).(*ua.DatagramWriterGroupTransport2DataType)
	if ts == nil {
		return true
	}
	want, err := qos.Parse(ts.QosCategory, ts.DatagramQos, true)
	if err != nil || want.Category == "" {
		return true
	}
	for _, caps := range c.publisherCapabilities(ac, e) {
		if !c.supportsQos(caps, want) {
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
// caps allows the QoS want (Part 81 §6.2.7, §10.40). Without the Object or
// the Variable there is no restriction ("If this capability is not present,
// it indicates that no restrictions are defined by this instance", §6.2.7).
//
// Library interpretation, as Part 81 defines neither a comparison nor what a
// value that cannot be read means: a null value is an empty array (Part 6
// §5.1.11), which has no entry and so allows no QoS; a Variable that does
// not read as an array of well-formed PublisherQosDataTypes (no Good
// StatusCode, another type, an element that is null, does not decode or
// breaks §10.40 or Part 14 Table 118) allows none either, whatever its other
// elements are, and is never taken for a missing one. An entry matches when
// it has what want asks for (qos.Settings.Within).
func (c *Connections) supportsQos(caps *ua.NodeID, want qos.Settings) bool {
	v := c.childID(caps, "SupportedQos")
	if v == nil {
		return true
	}
	entries, ok := c.supportedQos(v)
	return ok && slices.ContainsFunc(entries, want.Within)
}

// supportedQos reads the SupportedQos Variable v; ok is false when it cannot
// be read as one.
func (c *Connections) supportedQos(v *ua.NodeID) (entries []qos.Settings, ok bool) {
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
		s, _ := uafx.DecodeStructure(eo, idx)
		q, ok := s.(*uafx.PublisherQos)
		if !ok {
			return nil, false
		}
		e, err := qos.Parse(q.QosCategory, q.DatagramQos, true)
		if err != nil {
			return nil, false
		}
		entries = append(entries, e)
	}
	return entries, true
}

// eoBody returns the decoded body of eo, nil for none.
func eoBody(eo *ua.ExtensionObject) any {
	if eo == nil {
		return nil
	}
	return eo.Value
}
