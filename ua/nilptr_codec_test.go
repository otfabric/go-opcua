// SPDX-License-Identifier: MIT

package ua

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/otfabric/go-opcua/id"
	"github.com/stretchr/testify/require"
)

// roundTripIdempotent verifies that encoding is symmetric with decoding:
// encode(v) -> b1, decode(b1) -> v2, encode(v2) -> b2, and b1 == b2.
//
// This is the property that guarantees a message survives the wire. It is
// stronger than a single encode/decode because nil pointers are normalized
// to their zero value on decode; the second encode must reproduce the first.
func roundTripIdempotent(t *testing.T, v interface{}) {
	t.Helper()

	b1, err := Encode(v)
	require.NoError(t, err, "first encode failed")

	// Decode via the service registry so we exercise the same path the
	// secure channel uses for requests/responses.
	tid := ServiceTypeID(v)
	require.NotZero(t, tid, "type not registered as a service: %T", v)
	full := append(mustEncode(t, NewFourByteNodeID(0, tid)), b1...)

	_, decoded, err := DecodeService(full)
	require.NoError(t, err, "DecodeService failed for %T", v)

	b2, err := Encode(decoded)
	require.NoError(t, err, "second encode failed")

	require.Equal(t, b1, b2, "re-encoded bytes differ for %T", v)
}

func mustEncode(t *testing.T, v interface{}) []byte {
	t.Helper()
	b, err := Encode(v)
	require.NoError(t, err)
	return b
}

// header returns a fully-populated RequestHeader like a client would send.
func testRequestHeader() *RequestHeader {
	return &RequestHeader{
		AuthenticationToken: NewTwoByteNodeID(0),
		AdditionalHeader:    NewExtensionObject(nil),
	}
}

func TestNilPointerCodec_QueryFirst(t *testing.T) {
	cases := []struct {
		name string
		req  *QueryFirstRequest
	}{
		{
			name: "empty",
			req:  &QueryFirstRequest{RequestHeader: testRequestHeader()},
		},
		{
			name: "with node types and no filter",
			req: &QueryFirstRequest{
				RequestHeader: testRequestHeader(),
				NodeTypes: []*NodeTypeDescription{
					{
						TypeDefinitionNode: NewNumericExpandedNodeID(0, id.BaseObjectType),
						IncludeSubTypes:    true,
						DataToReturn: []*QueryDataDescription{
							{AttributeID: AttributeIDValue},
						},
					},
				},
			},
		},
		{
			name: "with literal filter",
			req: &QueryFirstRequest{
				RequestHeader: testRequestHeader(),
				NodeTypes: []*NodeTypeDescription{
					{TypeDefinitionNode: NewNumericExpandedNodeID(0, id.BaseObjectType)},
				},
				Filter: &ContentFilter{
					Elements: []*ContentFilterElement{
						{
							FilterOperator: FilterOperatorEquals,
							FilterOperands: []*ExtensionObject{
								litOperand(MustVariant(int32(1))),
								litOperand(MustVariant(int32(1))),
							},
						},
					},
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			roundTripIdempotent(t, tc.req)
		})
	}
}

func TestNilPointerCodec_QueryNext(t *testing.T) {
	roundTripIdempotent(t, &QueryNextRequest{
		RequestHeader:     testRequestHeader(),
		ContinuationPoint: []byte{0x01, 0x02, 0x03},
	})
}

func TestNilPointerCodec_ContentFilterOperands(t *testing.T) {
	req := &QueryFirstRequest{
		RequestHeader: testRequestHeader(),
		NodeTypes: []*NodeTypeDescription{
			{TypeDefinitionNode: NewNumericExpandedNodeID(0, id.BaseObjectType)},
		},
		Filter: &ContentFilter{
			Elements: []*ContentFilterElement{
				{
					FilterOperator: FilterOperatorAnd,
					FilterOperands: []*ExtensionObject{
						elemOperand(1),
						elemOperand(2),
					},
				},
				{
					FilterOperator: FilterOperatorEquals,
					FilterOperands: []*ExtensionObject{
						attrOperand(),
						litOperand(MustVariant("x")),
					},
				},
				{
					FilterOperator: FilterOperatorIsNull,
					FilterOperands: []*ExtensionObject{
						simpleAttrOperand(),
					},
				},
			},
		},
	}
	roundTripIdempotent(t, req)
}

func litOperand(v *Variant) *ExtensionObject {
	return &ExtensionObject{
		EncodingMask: ExtensionObjectBinary,
		TypeID:       NewNumericExpandedNodeID(0, id.LiteralOperandEncodingDefaultBinary),
		Value:        LiteralOperand{Value: v},
	}
}

func elemOperand(i uint32) *ExtensionObject {
	return &ExtensionObject{
		EncodingMask: ExtensionObjectBinary,
		TypeID:       NewNumericExpandedNodeID(0, id.ElementOperandEncodingDefaultBinary),
		Value:        ElementOperand{Index: i},
	}
}

func attrOperand() *ExtensionObject {
	return &ExtensionObject{
		EncodingMask: ExtensionObjectBinary,
		TypeID:       NewNumericExpandedNodeID(0, id.AttributeOperandEncodingDefaultBinary),
		Value: AttributeOperand{
			NodeID:      NewTwoByteNodeID(0),
			AttributeID: AttributeIDValue,
		},
	}
}

func simpleAttrOperand() *ExtensionObject {
	return &ExtensionObject{
		EncodingMask: ExtensionObjectBinary,
		TypeID:       NewNumericExpandedNodeID(0, id.SimpleAttributeOperandEncodingDefaultBinary),
		Value: SimpleAttributeOperand{
			TypeDefinitionID: NewNumericNodeID(0, id.BaseEventType),
			AttributeID:      AttributeIDValue,
		},
	}
}

// TestNilPointerCodec_NullNodeID verifies a nil *NodeID inside a struct now
// round-trips as a null NodeID instead of corrupting the stream.
func TestNilPointerCodec_NullNodeID(t *testing.T) {
	// ReadValueID has a *NodeID field; leave it nil.
	rvid := &ReadValueID{AttributeID: AttributeIDValue}
	b, err := Encode(rvid)
	require.NoError(t, err)

	var got ReadValueID
	_, err = Decode(b, &got)
	require.NoError(t, err)
	require.NotNil(t, got.NodeID)
	require.Equal(t, NewTwoByteNodeID(0), got.NodeID)
}

// TestNilPointerCodec_Variant: a nil pointer of a built-in type is the null
// value of the type (Part 6 §5.1.2 Table 1), as a scalar and as an element
// of an array, in the binary, the JSON and the XML DataEncoding.
func TestNilPointerCodec_Variant(t *testing.T) {
	for name, c := range map[string]struct {
		scalar, array interface{}
		binary        string // the null value
		json, element string // the Variant; null where the element is not
		legacyBody    string
		want          interface{}
	}{
		"Guid": {(*GUID)(nil), []*GUID{nil}, "00000000000000000000000000000000", `{"UaType":14}`,
			`"00000000-0000-0000-0000-000000000000"`, `"00000000-0000-0000-0000-000000000000"`, zeroGUID()},
		"ByteString":     {[]byte(nil), [][]byte{nil}, "ffffffff", `{"UaType":15}`, "", "", []byte(nil)},
		"NodeId":         {(*NodeID)(nil), []*NodeID{nil}, "0000", `{"UaType":17}`, "", "", NewTwoByteNodeID(0)},
		"ExpandedNodeId": {(*ExpandedNodeID)(nil), []*ExpandedNodeID{nil}, "0000", `{"UaType":18}`, "", "", NewTwoByteExpandedNodeID(0)},
		"QualifiedName":  {(*QualifiedName)(nil), []*QualifiedName{nil}, "0000ffffffff", `{"UaType":20}`, "", "", &QualifiedName{}},
		"LocalizedText":  {(*LocalizedText)(nil), []*LocalizedText{nil}, "00", `{"UaType":21}`, "", "", &LocalizedText{}},
		"ExtensionObject": {(*ExtensionObject)(nil), []*ExtensionObject{nil}, "000000", `{"UaType":22}`, "", "",
			&ExtensionObject{TypeID: NewTwoByteExpandedNodeID(0)}},
		"zero ExtensionObject": {&ExtensionObject{}, []*ExtensionObject{{}}, "000000", `{"UaType":22}`, "", "",
			&ExtensionObject{TypeID: NewTwoByteExpandedNodeID(0)}},
		"DataValue":      {(*DataValue)(nil), []*DataValue{nil}, "00", `{"UaType":23}`, "", "", &DataValue{}},
		"DiagnosticInfo": {(*DiagnosticInfo)(nil), []*DiagnosticInfo{nil}, "00", `{"UaType":25}`, "", "", &DiagnosticInfo{}},
	} {
		t.Run(name, func(t *testing.T) {
			element, legacy := "null", "null"
			if c.element != "" {
				element, legacy = c.element, c.legacyBody
			}
			if strings.HasSuffix(name, "ExtensionObject") {
				// An empty object outside of an array (§5.4.2.16).
				legacy = "{}"
			}
			scalar, array := MustVariant(c.scalar), MustVariant(c.array)
			typ := fmt.Sprintf("%02x", scalar.EncodingMask())
			require.Equal(t, typ+c.binary, binOf(t, scalar))
			require.Equal(t, fmt.Sprintf("%02x01000000", array.EncodingMask())+c.binary, binOf(t, array))
			require.Equal(t, c.binary, binOf(t, c.scalar))
			require.Equal(t, "01000000"+c.binary, binOf(t, c.array))
			require.NotPanics(t, func() { _, _ = scalar.String(), array.String() })

			// "The field is not encoded if the value is a NULL" (Part 6
			// §5.4.2.17); an element is (§5.4.2.1, §5.4.5).
			b, err := EncodeJSON(scalar)
			require.NoError(t, err)
			require.Equal(t, c.json, string(b))
			b, err = EncodeJSON(&DataValue{EncodingMask: DataValueValue, Value: scalar})
			require.NoError(t, err)
			require.Equal(t, c.json, string(b))
			b, err = EncodeJSON(array)
			require.NoError(t, err)
			require.Equal(t, c.json[:len(c.json)-1]+`,"Value":[`+element+`]}`, string(b))
			// The VerboseEncoding has the literal null (§5.4.2.1).
			b, err = EncodeJSON(scalar, WithJSONForm(JSONVerbose))
			require.NoError(t, err)
			require.Equal(t, c.json[:len(c.json)-1]+`,"Value":`+legacy+`}`, string(b))

			for enc, f := range map[string]func(v *Variant) (*Variant, error){
				"binary": func(v *Variant) (*Variant, error) {
					out := new(Variant)
					_, err := out.Decode(mustEncode(t, v))
					return out, err
				},
				"json": func(v *Variant) (*Variant, error) {
					b, err := EncodeJSON(v)
					require.NoError(t, err)
					out := new(Variant)
					return out, DecodeJSON(b, out)
				},
				"xml": func(v *Variant) (*Variant, error) {
					b, err := EncodeXML(v)
					require.NoError(t, err)
					out := new(Variant)
					return out, DecodeXML(b, out)
				},
			} {
				out, err := f(scalar)
				require.NoError(t, err, enc)
				require.Equal(t, scalar.Type(), out.Type(), enc)
				require.Equal(t, mustEncode(t, MustVariant(c.want)), mustEncode(t, out), enc)
				out, err = f(array)
				require.NoError(t, err, enc)
				require.Equal(t, mustEncode(t, array), mustEncode(t, out), enc)
			}
		})
	}

	// A Variant that names a type and has no value.
	b, err := EncodeJSON(&Variant{mask: byte(TypeIDInt32)})
	require.NoError(t, err)
	require.Equal(t, `{"UaType":6}`, string(b))
	// The null XmlElement of a structure field.
	require.Equal(t, "ffffffff", binOf(t, (*XMLElement)(nil)))
	// A value that is not null stays.
	b, err = EncodeJSON(MustVariant([]byte{}))
	require.NoError(t, err)
	require.Equal(t, `{"UaType":15,"Value":""}`, string(b))
}

// FuzzNullElements replaces elements of an array of a Variant with nil: it
// encodes as the array with the null value in their place.
func FuzzNullElements(f *testing.F) {
	for _, typ := range []TypeID{TypeIDGUID, TypeIDNodeID, TypeIDExpandedNodeID, TypeIDQualifiedName,
		TypeIDLocalizedText, TypeIDExtensionObject, TypeIDDataValue, TypeIDVariant, TypeIDDiagnosticInfo} {
		f.Add([]byte{byte(typ) | VariantArrayValues, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, uint8(1))
	}
	f.Fuzz(func(t *testing.T, data []byte, nils uint8) {
		v := new(Variant)
		if _, err := v.Decode(data); err != nil || v.Type() == TypeIDNull || len(v.arrayDimensions) > 1 {
			return
		}
		vals := reflect.ValueOf(v.Value())
		if vals.Kind() != reflect.Slice || vals.Type().Elem().Kind() != reflect.Pointer {
			return
		}
		for i := 0; i < vals.Len() && i < 8; i++ {
			if nils&(1<<i) != 0 {
				vals.Index(i).SetZero()
			}
		}
		b, err := Encode(v)
		if err != nil {
			t.Fatal(err)
		}
		out := new(Variant)
		if n, err := out.Decode(b); err != nil || n != len(b) || out.ArrayLength() != v.ArrayLength() {
			t.Fatalf("decoded %d of %d bytes: %v", n, len(b), err)
		}
		again, err := Encode(out)
		if err != nil || !bytes.Equal(b, again) {
			t.Fatalf("% x encodes as % x: %v", b, again, err)
		}
		if _, err := EncodeJSON(v); err != nil && !errors.Is(err, StatusBadEncodingLimitsExceeded) {
			t.Fatal(err)
		}
	})
}
