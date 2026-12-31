// SPDX-License-Identifier: MIT

package ua

import (
	"fmt"
	"math"
	"reflect"

	"github.com/otfabric/go-opcua/errors"
)

// The structures that nearly every message has, or has many of, are encoded and
// decoded by functions that name their fields instead of the ones made from
// their type: the RequestHeader and ResponseHeader, and the elements of the
// Read, Write and Publish services. The result is the same (TestHotStructs
// compares them), also when they are traced: then the general ones are used.

// hotStruct has the functions of a pointer to a structure.
type hotStruct struct {
	encode encodeFunc
	decode decodeFunc // to a new value; the caller sets b.pos back when it fails
}

// hotSlice has the functions of a slice, which is not nil, for its elements.
type hotSlice struct {
	encode encodeFunc
	decode func(b *Buffer, v reflect.Value, n int)
}

var (
	hotStructs map[reflect.Type]hotStruct // by the type of the pointer
	hotSlices  map[reflect.Type]hotSlice
)

func init() {
	hotStructs, hotSlices = map[reflect.Type]hotStruct{}, map[reflect.Type]hotSlice{}
	addHot(appendRequestHeader, readRequestHeader)
	addHot(appendResponseHeader, readResponseHeader)
	addHot(appendReadValueID, readReadValueID)
	addHot(appendWriteValue, readWriteValue)
	addHot(appendMonitoredItemNotification, readMonitoredItemNotification)
	addHot(appendEventFieldList, readEventFieldList)
	addHot(appendDataChangeNotification, readDataChangeNotification)
	addHot(appendNotificationMessage, readNotificationMessage)
	addHot(appendPublishResponse, readPublishResponse)
	addHot((*NodeID).appendBinary, func(b *Buffer) *NodeID { return readPointer(b, new(NodeID)) })
	addHot((*Variant).appendBinary, func(b *Buffer) *Variant { return readPointer(b, new(Variant)) })
	addHot((*DataValue).appendBinary, func(b *Buffer) (d *DataValue) {
		readNewDataValue(b, &d)
		return d
	})
	addHot((*DiagnosticInfo).appendBinary, func(b *Buffer) *DiagnosticInfo { return readPointer(b, new(DiagnosticInfo)) })
	addHot((*ExtensionObject).appendBinary, func(b *Buffer) *ExtensionObject { return readPointer(b, new(ExtensionObject)) })

	addHotSlice(appendStringValue, (*Buffer).ReadString)
	addHotSlice(appendUint32Value, (*Buffer).ReadUint32)
	addHotSlice(appendStatusCode, readStatusCode)
}

func appendStringValue(s string, b []byte, _ int) ([]byte, error) { return appendString(b, s) }
func appendUint32Value(n uint32, b []byte, _ int) ([]byte, error) { return appendUint32(b, n), nil }
func appendStatusCode(c StatusCode, b []byte, _ int) ([]byte, error) {
	return appendUint32(b, uint32(c)), nil
}
func readStatusCode(b *Buffer) StatusCode { return StatusCode(b.ReadUint32()) }

func addHot[T any](enc func(*T, []byte, int) ([]byte, error), dec func(*Buffer) *T) {
	hotStructs[reflect.TypeFor[*T]()] = hotStruct{
		encode: func(b []byte, v reflect.Value, depth int) ([]byte, error) {
			return enc(v.Interface().(*T), b, depth)
		},
		decode: func(b *Buffer, v reflect.Value) { *v.Addr().Interface().(**T) = dec(b) },
	}
	addHotSlice(enc, dec)
}

func addHotSlice[T any](enc func(T, []byte, int) ([]byte, error), dec func(*Buffer) T) {
	hotSlices[reflect.TypeFor[[]T]()] = hotSlice{
		encode: func(b []byte, v reflect.Value, depth int) ([]byte, error) {
			var s []T
			if v.CanAddr() {
				s = *v.Addr().Interface().(*[]T) // does not allocate
			} else {
				s = v.Interface().([]T)
			}
			return appendSlice(b, s, enc, depth)
		},
		decode: func(b *Buffer, v reflect.Value, n int) {
			s := make([]T, n)
			for i := range s {
				pos := b.pos
				if s[i] = dec(b); b.err != nil {
					b.pos = pos
					return
				}
			}
			*v.Addr().Interface().(*[]T) = s
		},
	}
}

// appendSlice appends the array s, whose elements enc appends.
func appendSlice[T any](b []byte, s []T, enc func(T, []byte, int) ([]byte, error), depth int) ([]byte, error) {
	if s == nil {
		return appendUint32(b, null), nil
	}
	if len(s) > math.MaxInt32 {
		return b, fmt.Errorf("%w: %d > %d", errors.ErrArrayTooLarge, len(s), math.MaxInt32)
	}
	b = appendUint32(b, uint32(len(s)))
	var err error
	for _, x := range s {
		if b, err = enc(x, b, depth); err != nil {
			return b, err
		}
	}
	return b, nil
}

// readField reads s, a slice, with the checks of newSliceDecoder.
func readField[T any](b *Buffer, s *[]T) {
	if b.err == nil {
		decoderOf(reflect.TypeFor[[]T]())(b, reflect.ValueOf(s).Elem())
	}
}

func appendRequestHeader(h *RequestHeader, b []byte, depth int) ([]byte, error) {
	if h == nil {
		h = &RequestHeader{}
	}
	b, err := h.AuthenticationToken.appendBinary(b, depth)
	if err != nil {
		return b, err
	}
	b = appendTime(b, h.Timestamp)
	b = appendUint32(b, h.RequestHandle)
	b = appendUint32(b, h.ReturnDiagnostics)
	if b, err = appendString(b, h.AuditEntryID); err != nil {
		return b, err
	}
	b = appendUint32(b, h.TimeoutHint)
	return h.AdditionalHeader.appendBinary(b, depth)
}

func readRequestHeader(b *Buffer) *RequestHeader {
	h := new(RequestHeader)
	h.AuthenticationToken = readPointer(b, new(NodeID))
	h.Timestamp = b.ReadTime()
	h.RequestHandle = b.ReadUint32()
	h.ReturnDiagnostics = b.ReadUint32()
	h.AuditEntryID = b.ReadString()
	h.TimeoutHint = b.ReadUint32()
	h.AdditionalHeader = readPointer(b, new(ExtensionObject))
	return h
}

func appendResponseHeader(h *ResponseHeader, b []byte, depth int) ([]byte, error) {
	if h == nil {
		h = &ResponseHeader{}
	}
	b = appendTime(b, h.Timestamp)
	b = appendUint32(b, h.RequestHandle)
	b = appendUint32(b, uint32(h.ServiceResult))
	b, err := h.ServiceDiagnostics.appendBinary(b, depth)
	if err != nil {
		return b, err
	}
	if b, err = appendSlice(b, h.StringTable, appendStringValue, depth); err != nil {
		return b, err
	}
	return h.AdditionalHeader.appendBinary(b, depth)
}

func readResponseHeader(b *Buffer) *ResponseHeader {
	h := new(ResponseHeader)
	h.Timestamp = b.ReadTime()
	h.RequestHandle = b.ReadUint32()
	h.ServiceResult = StatusCode(b.ReadUint32())
	h.ServiceDiagnostics = readPointer(b, new(DiagnosticInfo))
	readField(b, &h.StringTable)
	h.AdditionalHeader = readPointer(b, new(ExtensionObject))
	return h
}

func appendReadValueID(r *ReadValueID, b []byte, depth int) ([]byte, error) {
	if r == nil {
		r = &ReadValueID{}
	}
	b, err := r.NodeID.appendBinary(b, depth)
	if err != nil {
		return b, err
	}
	if b, err = appendString(appendUint32(b, uint32(r.AttributeID)), r.IndexRange); err != nil {
		return b, err
	}
	return r.DataEncoding.appendBinary(b, depth)
}

func readReadValueID(b *Buffer) *ReadValueID {
	r := new(ReadValueID)
	r.NodeID = readPointer(b, new(NodeID))
	r.AttributeID = AttributeID(b.ReadUint32())
	r.IndexRange = b.ReadString()
	r.DataEncoding = readPointer(b, new(QualifiedName))
	return r
}

func appendWriteValue(w *WriteValue, b []byte, depth int) ([]byte, error) {
	if w == nil {
		w = &WriteValue{}
	}
	b, err := w.NodeID.appendBinary(b, depth)
	if err != nil {
		return b, err
	}
	if b, err = appendString(appendUint32(b, uint32(w.AttributeID)), w.IndexRange); err != nil {
		return b, err
	}
	return w.Value.appendBinary(b, depth)
}

func readWriteValue(b *Buffer) *WriteValue {
	w := new(WriteValue)
	w.NodeID = readPointer(b, new(NodeID))
	w.AttributeID = AttributeID(b.ReadUint32())
	w.IndexRange = b.ReadString()
	if b.err == nil {
		readNewDataValue(b, &w.Value)
	}
	return w
}

func appendMonitoredItemNotification(n *MonitoredItemNotification, b []byte, depth int) ([]byte, error) {
	if n == nil {
		n = &MonitoredItemNotification{}
	}
	return n.Value.appendBinary(appendUint32(b, n.ClientHandle), depth)
}

func readMonitoredItemNotification(b *Buffer) *MonitoredItemNotification {
	// The notification of an item is one allocation, and shares none with
	// that of another item: a client may keep the last value of each.
	x := new(struct {
		n MonitoredItemNotification
		d DataValue
		v Variant
	})
	x.n.ClientHandle = b.ReadUint32()
	x.n.Value = &x.d
	if b.err == nil {
		x.d.readInto(b, &x.v)
	}
	return &x.n
}

func appendEventFieldList(l *EventFieldList, b []byte, depth int) ([]byte, error) {
	if l == nil {
		l = &EventFieldList{}
	}
	return appendSlice(appendUint32(b, l.ClientHandle), l.EventFields, (*Variant).appendBinary, depth)
}

func readEventFieldList(b *Buffer) *EventFieldList {
	l := new(EventFieldList)
	l.ClientHandle = b.ReadUint32()
	readField(b, &l.EventFields)
	return l
}

func appendDataChangeNotification(n *DataChangeNotification, b []byte, depth int) ([]byte, error) {
	if n == nil {
		n = &DataChangeNotification{}
	}
	b, err := appendSlice(b, n.MonitoredItems, appendMonitoredItemNotification, depth)
	if err != nil {
		return b, err
	}
	return appendSlice(b, n.DiagnosticInfos, (*DiagnosticInfo).appendBinary, depth)
}

func readDataChangeNotification(b *Buffer) *DataChangeNotification {
	n := new(DataChangeNotification)
	readField(b, &n.MonitoredItems)
	readField(b, &n.DiagnosticInfos)
	return n
}

func appendNotificationMessage(m *NotificationMessage, b []byte, depth int) ([]byte, error) {
	if m == nil {
		m = &NotificationMessage{}
	}
	b = appendTime(appendUint32(b, m.SequenceNumber), m.PublishTime)
	return appendSlice(b, m.NotificationData, (*ExtensionObject).appendBinary, depth)
}

func readNotificationMessage(b *Buffer) *NotificationMessage {
	m := new(NotificationMessage)
	m.SequenceNumber = b.ReadUint32()
	m.PublishTime = b.ReadTime()
	readField(b, &m.NotificationData)
	return m
}

func appendPublishResponse(r *PublishResponse, b []byte, depth int) ([]byte, error) {
	if r == nil {
		r = &PublishResponse{}
	}
	b, err := appendResponseHeader(r.ResponseHeader, b, depth)
	if err != nil {
		return b, err
	}
	if b, err = appendSlice(appendUint32(b, r.SubscriptionID), r.AvailableSequenceNumbers, appendUint32Value, depth); err != nil {
		return b, err
	}
	if b, err = appendNotificationMessage(r.NotificationMessage, appendBool(b, r.MoreNotifications), depth); err != nil {
		return b, err
	}
	if b, err = appendSlice(b, r.Results, appendStatusCode, depth); err != nil {
		return b, err
	}
	return appendSlice(b, r.DiagnosticInfos, (*DiagnosticInfo).appendBinary, depth)
}

func readPublishResponse(b *Buffer) *PublishResponse {
	r := new(PublishResponse)
	r.ResponseHeader = readResponseHeader(b)
	r.SubscriptionID = b.ReadUint32()
	readField(b, &r.AvailableSequenceNumbers)
	r.MoreNotifications = b.ReadBool()
	r.NotificationMessage = readNotificationMessage(b)
	readField(b, &r.Results)
	readField(b, &r.DiagnosticInfos)
	return r
}
