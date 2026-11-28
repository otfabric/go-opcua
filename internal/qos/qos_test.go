// SPDX-License-Identifier: MIT

package qos

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

func eo(v any) *ua.ExtensionObject { return ua.NewExtensionObject(v) }
func tx(label string) *ua.ExtensionObject {
	return eo(&ua.TransmitQosPriorityDataType{PriorityLabel: label})
}
func rx(label string) *ua.ExtensionObject {
	return eo(&ua.ReceiveQosPriorityDataType{PriorityLabel: label})
}

// further is an element of a type that is not registered, as Decode returns
// it.
func further(id uint32) *ua.ExtensionObject {
	return &ua.ExtensionObject{EncodingMask: ua.ExtensionObjectBinary, TypeID: ua.NewNumericExpandedNodeID(7, id), RawBody: []byte{1}}
}

// TestNormalizeCategory: the scheme and the host compare without regard to
// the case of ASCII letters, and nothing else.
func TestNormalizeCategory(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"":                          "",
		"Opc.qos.cat://priority":    CategoryPriority,
		"OPC.QOS.CAT://PRIORITY":    CategoryPriority,
		CategoryPriority:            CategoryPriority,
		"Opc.qos.cat://Vendor/Fast": "opc.qos.cat://vendor/Fast",
		"Opc.qos.cat://Vendor?Q":    "opc.qos.cat://vendor?Q",
		"Opc.qos.cat://Vendor#F":    "opc.qos.cat://vendor#F",
		"Priority":                  "Priority",
		" Opc.qos.cat://priority":   " opc.qos.cat://priority",
		"opc.qos.cat://prİority":    "opc.qos.cat://prİority",
		"opc.qos.cat://Ky-vendor":   "opc.qos.cat://Ky-vendor",
	} {
		assert.Equal(t, want, NormalizeCategory(in), "%q", in)
		assert.Equal(t, want, NormalizeCategory(want), "%q", want)
	}
}

// TestParse: what Part 14 Table 118, §6.4.1.2.6 and §6.4.1.3.6 allow is read,
// and what they do not allow is refused with the field.
func TestParse(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		category string
		qos      []*ua.ExtensionObject
		transmit bool
		want     Settings
		err      string
	}{
		"best effort, null":          {want: Settings{}},
		"best effort, empty":         {qos: []*ua.ExtensionObject{}, transmit: true, want: Settings{}},
		"best effort, element":       {qos: []*ua.ExtensionObject{tx("a")}, transmit: true, err: "DatagramQos: must be empty when the QosCategory is (best effort)"},
		"best effort, further":       {qos: []*ua.ExtensionObject{further(1)}, err: "DatagramQos: must be empty when the QosCategory is (best effort)"},
		"priority, transmit":         {"Opc.qos.cat://priority", []*ua.ExtensionObject{tx("a")}, true, Settings{CategoryPriority, []Element{{TransmitPriority, "a"}}}, ""},
		"priority, further elements": {CategoryPriority, []*ua.ExtensionObject{further(1), tx("a"), further(2)}, true, Settings{CategoryPriority, []Element{{}, {TransmitPriority, "a"}, {}}}, ""},
		"priority, receive":          {CategoryPriority, []*ua.ExtensionObject{rx("a")}, false, Settings{CategoryPriority, []Element{{ReceivePriority, "a"}}}, ""},
		"priority, both":             {CategoryPriority, []*ua.ExtensionObject{rx("a"), tx("b")}, false, Settings{CategoryPriority, []Element{{ReceivePriority, "a"}, {TransmitPriority, "b"}}}, ""},
		"priority, no element":       {"Opc.qos.cat://priority", nil, true, Settings{}, "DatagramQos: needs a priority element with the QosCategory Opc.qos.cat://priority"},
		"priority, only further":     {CategoryPriority, []*ua.ExtensionObject{further(1)}, true, Settings{}, "DatagramQos: needs a priority element with the QosCategory opc.qos.cat://priority"},
		"receive of a WriterGroup":   {CategoryPriority, []*ua.ExtensionObject{tx("a"), rx("a")}, true, Settings{}, "DatagramQos[1]: a ReceiveQosPriorityDataType is not a TransmitQosDataType"},
		"other category":             {"opc.qos.cat://deadline", []*ua.ExtensionObject{further(1)}, true, Settings{"opc.qos.cat://deadline", []Element{{}}}, ""},
		"other category, no element": {"x", nil, true, Settings{Category: "x"}, ""},
		"duplicate transmit":         {CategoryPriority, []*ua.ExtensionObject{tx("a"), tx("b")}, true, Settings{}, "DatagramQos[1]: a second TransmitQosPriorityDataType"},
		"duplicate receive":          {CategoryPriority, []*ua.ExtensionObject{rx("a"), rx("b")}, false, Settings{}, "DatagramQos[1]: a second ReceiveQosPriorityDataType"},
		"duplicate further":          {CategoryPriority, []*ua.ExtensionObject{tx("a"), further(1), further(1)}, true, Settings{}, "DatagramQos[2]: a second ns=7;i=1"},
		"abstract":                   {CategoryPriority, []*ua.ExtensionObject{eo(&ua.QosDataType{})}, false, Settings{}, "DatagramQos[0]: *ua.QosDataType is abstract"},
		"abstract transmit":          {CategoryPriority, []*ua.ExtensionObject{eo(&ua.TransmitQosDataType{})}, true, Settings{}, "DatagramQos[0]: *ua.TransmitQosDataType is abstract"},
		"abstract receive":           {CategoryPriority, []*ua.ExtensionObject{eo(&ua.ReceiveQosDataType{})}, false, Settings{}, "DatagramQos[0]: *ua.ReceiveQosDataType is abstract"},
		"not a QosDataType":          {"x", []*ua.ExtensionObject{eo(&ua.DatagramWriterGroupTransportDataType{})}, true, Settings{}, "DatagramQos[0]: *ua.DatagramWriterGroupTransportDataType is not a QosDataType"},
		"nil":                        {"x", []*ua.ExtensionObject{nil}, true, Settings{}, "DatagramQos[0]: an element without a type"},
		"no TypeId":                  {"x", []*ua.ExtensionObject{{Value: &ua.TransmitQosPriorityDataType{}}}, true, Settings{}, "DatagramQos[0]: an element without a type"},
		"no NodeId":                  {"x", []*ua.ExtensionObject{{TypeID: &ua.ExpandedNodeID{}}}, true, Settings{}, "DatagramQos[0]: an element without a type"},
		"null":                       {"x", []*ua.ExtensionObject{{TypeID: ua.NewTwoByteExpandedNodeID(0)}}, true, Settings{}, "DatagramQos[0]: a null element"},
		"unknown type of namespace 0": {"x", []*ua.ExtensionObject{{TypeID: ua.NewNumericExpandedNodeID(0, 65000)}}, true,
			Settings{"x", []Element{{}}}, ""},
		"nil pointer": {"x", []*ua.ExtensionObject{{TypeID: ua.NewNumericExpandedNodeID(0, 23857), Value: (*ua.TransmitQosPriorityDataType)(nil)}}, true,
			Settings{"x", []Element{{}}}, ""},
		"decoded vendor type": {"x", []*ua.ExtensionObject{{TypeID: ua.NewNumericExpandedNodeID(3, 1), Value: &struct{}{}}}, true,
			Settings{"x", []Element{{}}}, ""},
		"namespace URI": {"x", []*ua.ExtensionObject{{TypeID: &ua.ExpandedNodeID{NodeID: ua.NewNumericNodeID(0, 1), NamespaceURI: "urn:v"}, Value: &struct{}{}}}, true,
			Settings{"x", []Element{{}}}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, err := Parse(tc.category, tc.qos, tc.transmit)
			if tc.err != "" {
				require.EqualError(t, err, tc.err)
				require.Equal(t, Settings{}, s)
				return
			}
			require.Nil(t, err)
			require.Equal(t, tc.want, s)
		})
	}
}

// TestUnsupported: best effort is what the library provides (Part 14
// §5.4.6.4).
func TestUnsupported(t *testing.T) {
	t.Parallel()
	require.Nil(t, Settings{}.Unsupported())
	require.ErrorContains(t, Settings{Category: CategoryPriority}.Unsupported(), "QosCategory: opc.qos.cat://priority cannot be provided")
	require.EqualError(t, Settings{Category: "x"}.Unsupported(), `QosCategory: "x" is not supported`)
}

// TestWithin: settings compare by category, concrete type and PriorityLabel.
func TestWithin(t *testing.T) {
	t.Parallel()
	s := func(category string, e ...Element) Settings { return Settings{category, e} }
	txA, rxA, txB := Element{TransmitPriority, "a"}, Element{ReceivePriority, "a"}, Element{TransmitPriority, "b"}
	for _, tc := range []struct {
		name     string
		want, in Settings
		ok       bool
	}{
		{"equal", s("c", txA), s("c", txA), true},
		{"further elements of the capability", s("c", txA), s("c", Element{}, txA, rxA), true},
		{"none asked for", s("c"), s("c", txA), true},
		{"category", s("c", txA), s("d", txA), false},
		{"label", s("c", txA), s("c", txB), false},
		{"label case", s("c", txA), s("c", Element{TransmitPriority, "A"}), false},
		{"type", s("c", txA), s("c", rxA), false},
		{"one of two", s("c", txA, rxA), s("c", txA), false},
		{"unknown types", s("c", Element{}), s("c", Element{}), false},
	} {
		assert.Equal(t, tc.ok, tc.want.Within(tc.in), tc.name)
	}
}
