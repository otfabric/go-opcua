// SPDX-License-Identifier: MIT

// Package qos reads the QosCategory and DatagramQos of PubSub datagram
// communication (OPC 10000-14 §6.4.1.1) for the PubSub runtime and for the
// PublisherCapabilities and SubscriberCapabilities of UAFX (OPC 10000-81
// §6.2.7, §6.2.8, §10.40, §10.48), so that all take the same settings for
// equal. It validates configurations and delivers
// nothing: the library sends datagrams best effort only.
package qos

import (
	"fmt"
	"reflect"
	"strings"

	"github.com/otfabric/go-opcua/ua"
)

// CategoryPriority is the normalized standard QosCategory of priority-based
// delivery (Part 14 §6.4.1.1.1, Table 118). A null or empty QosCategory is
// best effort.
const CategoryPriority = "opc.qos.cat://priority"

// Direction is the abstract type that the elements of a DatagramQos have.
type Direction int

const (
	// Both is QosDataType: the DatagramQos of a PubSubConnection (Part 14
	// §6.4.1.2.6).
	Both Direction = iota
	// Transmit is TransmitQosDataType: that of a WriterGroup (Part 14
	// §6.4.1.3.6) and of a PublisherQosDataType (Part 81 §10.40).
	Transmit
	// Receive is ReceiveQosDataType: that of a DataSetReader (Part 14
	// §6.4.1.6.3) and of a SubscriberQosDataType (Part 81 §10.48).
	Receive
)

// Kind is the concrete type of an element of a DatagramQos.
type Kind int

const (
	// Other is a type the library does not know: Table 118 allows further
	// elements, which other specifications may define.
	Other Kind = iota
	// TransmitPriority is a TransmitQosPriorityDataType.
	TransmitPriority
	// ReceivePriority is a ReceiveQosPriorityDataType.
	ReceivePriority
)

// Element is an element of a DatagramQos.
type Element struct {
	Kind Kind
	// Label is the PriorityLabel of a priority element.
	Label string
}

// Settings is a well-formed QosCategory with its DatagramQos.
type Settings struct {
	// Category is normalized.
	Category string
	Elements []Element
}

// Error is a QosCategory or DatagramQos that is refused.
type Error struct {
	// Field is the field, such as QosCategory or DatagramQos[1].
	Field string
	Msg   string
}

func (e *Error) Error() string { return e.Field + ": " + e.Msg }

// NormalizeCategory returns the form in which QosCategory values are
// compared.
//
// Library interpretation: the standard values have the form of a URI, and
// Part 14 §6.4.1.1.1 Table 118 prints "Opc.qos.cat://priority" where Part 82
// §5.6.4.2 prints "opc.qos.cat://priority". The scheme and the host of a URI
// compare without regard to case (RFC 3986 §3.1, §6.2.2.1), so the ASCII
// letters of both are lower-cased; what follows the host, and a value without
// "://", is kept.
func NormalizeCategory(s string) string {
	i := strings.Index(s, "://")
	if i < 0 {
		return s
	}
	end := len(s)
	if j := strings.IndexAny(s[i+3:], "/?#"); j >= 0 {
		end = i + 3 + j
	}
	b := []byte(s)
	for k, c := range b[:end] {
		if 'A' <= c && c <= 'Z' {
			b[k] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// Parse reads a QosCategory and its DatagramQos and refuses what Part 14
// does not allow: an element that is not of the type of the direction d; an
// abstract type; a concrete type twice (§6.4.1.2.6, §6.4.1.3.6, §6.4.1.6.3,
// Part 81 §10.40, §10.48); an element with best effort, and priority without
// a priority element (Table 118). Parse allows what the library cannot
// provide; see Settings.Unsupported.
func Parse(category string, datagramQos []*ua.ExtensionObject, d Direction) (Settings, *Error) {
	s := Settings{Category: NormalizeCategory(category)}
	seen := map[string]bool{}
	priority := false
	for i, eo := range datagramQos {
		e, key, problem := element(eo, d)
		if problem == "" && seen[key] {
			problem = "a second " + key
		}
		if problem != "" {
			return Settings{}, &Error{Field: fmt.Sprintf("DatagramQos[%d]", i), Msg: problem}
		}
		seen[key] = true
		priority = priority || e.Kind != Other
		s.Elements = append(s.Elements, e)
	}
	switch {
	case s.Category == "" && len(s.Elements) > 0:
		return Settings{}, &Error{Field: "DatagramQos", Msg: "must be empty when the QosCategory is (best effort)"}
	case s.Category == CategoryPriority && !priority:
		return Settings{}, &Error{Field: "DatagramQos", Msg: "needs a priority element with the QosCategory " + category}
	}
	return s, nil
}

// element reads an element of a DatagramQos. key names its concrete type;
// problem is why it is not allowed.
func element(eo *ua.ExtensionObject, d Direction) (e Element, key, problem string) {
	if eo == nil || eo.TypeID == nil || eo.TypeID.NodeID == nil {
		return e, "", "an element without a type"
	}
	v := body(eo)
	switch q := v.(type) {
	case *ua.TransmitQosPriorityDataType:
		if d == Receive {
			return e, "", "a TransmitQosPriorityDataType is not a ReceiveQosDataType"
		}
		return Element{TransmitPriority, q.PriorityLabel}, "TransmitQosPriorityDataType", ""
	case *ua.ReceiveQosPriorityDataType:
		if d == Transmit {
			return e, "", "a ReceiveQosPriorityDataType is not a TransmitQosDataType"
		}
		return Element{ReceivePriority, q.PriorityLabel}, "ReceiveQosPriorityDataType", ""
	case *ua.QosDataType, *ua.TransmitQosDataType, *ua.ReceiveQosDataType:
		return e, "", fmt.Sprintf("%T is abstract", v)
	}
	id := eo.TypeID.NodeID
	if eo.TypeID.NamespaceURI == "" && id.Namespace() == 0 {
		switch {
		case v != nil:
			return e, "", fmt.Sprintf("%T is not a QosDataType", v)
		case id.String() == ua.NewTwoByteNodeID(0).String():
			return e, "", "a null element"
		}
	}
	return e, eo.TypeID.NamespaceURI + id.String(), ""
}

// body returns the decoded body of eo, nil for none and for a nil pointer.
func body(eo *ua.ExtensionObject) any {
	if v := reflect.ValueOf(eo.Value); v.Kind() == reflect.Pointer && v.IsNil() {
		return nil
	}
	return eo.Value
}

// Unsupported returns why the library cannot provide s, nil for best effort.
//
// A PriorityLabel is translated into the values on the wire by the
// PriorityMappingTable of the network interface (OPC 10000-22), and when the
// QosCategory and PriorityLabel are not in it "the communication cannot be
// established" (Part 14 §5.4.6.4). The library has no such table. Library
// interpretation, as §5.4.6.4 names no state or StatusCode for it: the
// configuration is refused, with the priority category and with any other,
// rather than accepted and sent best effort or not at all.
func (s Settings) Unsupported() *Error {
	switch s.Category {
	case "":
		return nil
	case CategoryPriority:
		return &Error{Field: "QosCategory", Msg: s.Category + " cannot be provided: the runtime has no PriorityMappingTable (OPC 10000-22) for its PriorityLabel, so the communication cannot be established (Part 14 §5.4.6.4)"}
	}
	return &Error{Field: "QosCategory", Msg: fmt.Sprintf("%q is not supported", s.Category)}
}

// Within reports whether capability has what s asks for: the same
// QosCategory, and each element of s.
//
// Library interpretation, as Part 81 §6.2.7, §6.2.8, §10.40 and §10.48 define
// no comparison: two elements are equal when they have the same concrete type and the same
// PriorityLabel, compared as it is; an element of a type the library does
// not know equals nothing, as its fields are not known; capability may have
// further elements, which a configuration may omit (Part 14 Table 118).
func (s Settings) Within(capability Settings) bool {
	if s.Category != capability.Category {
		return false
	}
	have := map[Element]bool{}
	for _, e := range capability.Elements {
		have[e] = true
	}
	for _, e := range s.Elements {
		if e.Kind == Other || !have[e] {
			return false
		}
	}
	return true
}
