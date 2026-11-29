// SPDX-License-Identifier: MIT

package uadp

import (
	"github.com/otfabric/go-opcua/internal/nsindex"
	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/ua"
)

// The NamespaceIndexes of the DataSetMessages are those of the Namespaces of
// their DataSetMetaData: "The Subscriber must map namespace indices in received
// messages if the data is processed in the context of an OPC UA Server
// information model" and "If the DataSetMetaData is created outside the
// Publisher, the same mapping may be required in the Publisher" (Part 14
// §6.2.3.2.2). They are mapped with a NamespaceArray in the options and
// Namespaces in the DataSetMetaData.

// receivedNamespaces returns the Map of the indexes of the DataSetMetaData md
// to those of namespaces, nil if either is not known.
func receivedNamespaces(md *ua.DataSetMetaDataType, namespaces []string) *nsindex.Map {
	if md == nil || len(md.Namespaces) == 0 || len(namespaces) == 0 {
		return nil
	}
	return nsindex.New(nsindex.Table(md.Namespaces), namespaces)
}

// mapFields maps the fields of a received DataSetMessage.
func mapFields(ns *nsindex.Map, m *message.DataSetMessage) error {
	if ns == nil {
		return nil
	}
	for i, f := range m.Fields {
		if err := ns.Received(f.Value); err != nil {
			return wrapField(i, malformed("%v", err))
		}
	}
	return nil
}

// sent returns m with the indexes of its fields mapped to those of its
// DataSetMetaData, and the Map of those to the indexes here. A field with a
// namespace its DataSetMetaData does not have is sent as Bad_EncodingError: the
// indexes of the message have none for it.
func (e *encoder) sent(m *message.DataSetMessage) (*message.DataSetMessage, *nsindex.Map) {
	if len(e.opts.NamespaceArray) == 0 {
		return m, nil
	}
	md := e.metaData(m)
	here := receivedNamespaces(md, e.opts.NamespaceArray)
	if here == nil {
		return m, nil
	}
	ns := nsindex.New(e.opts.NamespaceArray, nsindex.Table(md.Namespaces))
	if ns.Identity() {
		return m, here
	}
	cp := *m
	cp.Fields = make([]*message.Field, len(m.Fields))
	for i, f := range m.Fields {
		cp.Fields[i] = f
		if f == nil {
			continue
		}
		v, err := ns.Sent(f.Value)
		if err != nil {
			v = badField(m.FieldEncoding)
		}
		x := *f
		x.Value = v
		cp.Fields[i] = &x
	}
	return &cp, here
}

// badField is the value of a field that is not sent (Part 14 §6.2.4.2 Table
// 34): the status, in place of the value with the Variant encoding.
func badField(enc message.FieldEncoding) *ua.DataValue {
	v := &ua.DataValue{EncodingMask: ua.DataValueStatusCode, Status: ua.StatusBadEncodingError}
	if enc == message.FieldEncodingVariant {
		v.Value = ua.MustVariant(ua.StatusBadEncodingError)
		v.EncodingMask |= ua.DataValueValue
	}
	return v
}
