// SPDX-License-Identifier: MIT

package ua

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/appcall"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
)

// appEncoder is a BinaryEncoder of the application.
type appEncoder struct{ panics bool }

func (e appEncoder) Encode() ([]byte, error) {
	if e.panics {
		panic("encoder")
	}
	return []byte{1, 2}, nil
}

// appDecoder is a BinaryDecoder of the application.
type appDecoder struct{ v byte }

func (d *appDecoder) Decode(b []byte) (int, error) {
	d.v = b[0]
	return 1, nil
}

// panicEncodings are DataTypeEncodings of the application that panic.
type panicEncodings struct{}

func (panicEncodings) DataTypeOf(*NodeID) *NodeID       { panic("encodings") }
func (panicEncodings) EncodingOf(*NodeID, byte) *NodeID { panic("encodings") }

// Codec code of the application runs with a deadline on a goroutine of its
// own (internal/appcall), with the same results; one that panics fails.
func TestApplicationCodecCode(t *testing.T) {
	cleanup.Register(t, appcall.AsApplication())

	b := NewBuffer(nil)
	b.WriteStruct(appEncoder{})
	require.NoError(t, b.Error())
	require.Equal(t, []byte{1, 2}, b.Bytes())
	b = NewBuffer(nil)
	b.WriteStruct(appEncoder{panics: true})
	require.ErrorIs(t, b.Error(), appcall.ErrPanic)
	d, err := Encode(struct{ E appEncoder }{})
	require.NoError(t, err)
	require.Equal(t, []byte{1, 2}, d)

	var d1 appDecoder
	b = NewBuffer([]byte{7})
	b.ReadStruct(&d1)
	require.NoError(t, b.Error())
	require.Equal(t, byte(7), d1.v)
	var d2 struct{ D *appDecoder }
	d2.D = &appDecoder{}
	_, err = Decode([]byte{8}, &d2)
	require.NoError(t, err)
	require.Equal(t, byte(8), d2.D.v)

	s := dynSetJSON(t)
	v, err := dynJSON(s, dtOuter, `"I":-7`)
	require.NoError(t, err)
	x, _ := v.Field("I")
	require.Equal(t, int32(-7), x)
	_, err = decodeDynamic(t, WithDynamicTypes(func(*NodeID) *DynamicTypes { panic("types") }))
	require.Error(t, err, "a function that panics knows no type")

	dt, bin, xml := dynID(900), dynID(901), dynID(902)
	eo := &ExtensionObject{EncodingMask: ExtensionObjectBinary, TypeID: &ExpandedNodeID{NodeID: bin}, RawBody: []byte{1, 2, 3}}
	doc, err := EncodeJSON(eo, WithDataTypeEncodings(tidEncodings{{dt, bin, xml}}))
	require.NoError(t, err)
	require.JSONEq(t, `{"UaTypeId":"ns=2;i=900","UaEncoding":1,"UaBody":"AQID"}`, string(doc))
	back := new(ExtensionObject)
	require.NoError(t, DecodeJSON(doc, back, WithDataTypeEncodings(tidEncodings{{dt, bin, xml}})))
	require.Equal(t, bin.String(), back.TypeID.NodeID.String())
	doc, err = EncodeJSON(eo, WithDataTypeEncodings(panicEncodings{}))
	require.NoError(t, err)
	require.Contains(t, string(doc), `"ns=2;i=901"`, "encodings that panic know no type")
	require.NoError(t, DecodeJSON(doc, back, WithDataTypeEncodings(panicEncodings{})))
}

// decodeDynamic decodes an ExtensionObject of a dynamic type with opts.
func decodeDynamic(t *testing.T, opts ...CodecOption) (*ExtensionObject, error) {
	t.Helper()
	eo := new(ExtensionObject)
	return eo, DecodeJSON([]byte(`{"UaTypeId":"`+dynID(dtOuter).String()+`","I":1}`), eo, opts...)
}
