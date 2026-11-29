// SPDX-License-Identifier: MIT

package uadp

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/ua"
)

// nsThing is a structure of urn:things, which is index 2 of nsOurs and 1 of
// the Namespaces of the DataSetMetaData of nsMetaData.
type nsThing struct {
	X     int32
	Inner *ua.ExtensionObject
}

var nsThingID = ua.NewNumericNodeID(2, 47001)

func init() { ua.RegisterExtensionObject(nsThingID, new(nsThing)) }

var (
	nsOurs   = []string{"http://opcfoundation.org/UA/", "urn:me", "urn:things"}
	nsOthers = []string{"http://opcfoundation.org/UA/", "urn:things", "urn:other"}
)

func nsMetaData(fields ...*ua.FieldMetaData) *ua.DataSetMetaDataType {
	return &ua.DataSetMetaDataType{Namespaces: []string{"urn:things", "urn:other"}, Fields: fields}
}

func nsNode(i uint16) *ua.NodeID { return ua.NewNumericNodeID(i, 70005) }

// TestNamespaces: the indexes of the fields on the wire are those of the
// Namespaces of the DataSetMetaData, and those of the NamespaceArray at either
// end (Part 14 §6.2.3.2.2).
func TestNamespaces(t *testing.T) {
	md := nsMetaData(&ua.FieldMetaData{Name: "n"}, &ua.FieldMetaData{Name: "eo"}, &ua.FieldMetaData{Name: "i"})
	fields := func() []*message.Field {
		return []*message.Field{vf(0, nsNode(2)),
			vf(1, ua.NewExtensionObject(&nsThing{X: 5, Inner: ua.NewExtensionObject(&nsThing{X: 6})})), vf(2, int32(7))}
	}
	for _, typ := range []message.DataSetMessageType{message.DataSetMessageKeyFrame, message.DataSetMessageDeltaFrame, message.DataSetMessageEvent,
		message.DataSetMessageActionRequest, message.DataSetMessageActionResponse} {
		for _, enc := range []message.FieldEncoding{message.FieldEncodingVariant, message.FieldEncodingDataValue} {
			action := typ == message.DataSetMessageActionRequest || typ == message.DataSetMessageActionResponse
			if action && enc == message.FieldEncodingDataValue {
				continue // not an encoding of an Action
			}
			t.Run(typ.String()+"/"+enc.String(), func(t *testing.T) {
				dsm := &message.DataSetMessage{Type: typ, Valid: true, FieldEncoding: enc, Fields: fields()}
				nm := &message.NetworkMessage{Messages: []*message.DataSetMessage{dsm}}
				if action {
					nm = actionRequestNM()
					nm.Messages = []*message.DataSetMessage{dsm}
					if typ == message.DataSetMessageActionResponse {
						nm.Action.Type = message.ActionResponse
					}
				}
				b, err := Encode(nm, &EncodeOptions{MetaData: metaLookup(md), NamespaceArray: nsOurs})
				require.NoError(t, err)
				require.Equal(t, fields(), dsm.Fields, "the message of the application")
				// On the wire: the same as of a Publisher with these indexes.
				got, err := Decode(b, nil)
				require.NoError(t, err)
				require.Equal(t, nsNode(1), got.Messages[0].Fields[0].Value.Value.Value())
				require.Equal(t, uint16(1), got.Messages[0].Fields[1].Value.Value.Value().(*ua.ExtensionObject).TypeID.NodeID.Namespace())

				got, err = Decode(b, &DecodeOptions{MetaData: metaLookup(md), NamespaceArray: nsOurs})
				require.NoError(t, err)
				for i, f := range got.Messages[0].Fields {
					want, err := ua.Encode(dsm.Fields[i].Value.Value)
					require.NoError(t, err)
					have, err := ua.Encode(f.Value.Value)
					require.NoError(t, err)
					require.Equal(t, want, have)
				}
				x := got.Messages[0].Fields[1].Value.Value.Value().(*ua.ExtensionObject).Value.(*nsThing)
				require.Equal(t, int32(6), x.Inner.Value.(*nsThing).X)

				// A Subscriber that does not know the namespace.
				got, err = Decode(b, &DecodeOptions{MetaData: metaLookup(md), NamespaceArray: nsOurs[:2]})
				require.NoError(t, err)
				require.Equal(t, ua.NewStringNodeID(0, "nsu=urn:things;i=70005"), got.Messages[0].Fields[0].Value.Value.Value())
				require.NotNil(t, got.Messages[0].Fields[1].Value.Value.Value().(*ua.ExtensionObject).RawBody)
			})
		}
	}
}

// Without the tables of both ends the indexes are as they are.
func TestNamespacesUnknown(t *testing.T) {
	nm := &message.NetworkMessage{Messages: []*message.DataSetMessage{keyFrame(message.FieldEncodingVariant, vf(0, nsNode(2)))}}
	md := &ua.DataSetMetaDataType{Fields: []*ua.FieldMetaData{{}}}
	for _, o := range []struct {
		enc *EncodeOptions
		dec *DecodeOptions
	}{
		{nil, nil},
		{&EncodeOptions{NamespaceArray: nsOurs}, &DecodeOptions{NamespaceArray: nsOurs}},
		{&EncodeOptions{NamespaceArray: nsOurs, MetaData: metaLookup(md)}, &DecodeOptions{NamespaceArray: nsOurs, MetaData: metaLookup(md)}},
		{&EncodeOptions{MetaData: metaLookup(nsMetaData())}, &DecodeOptions{MetaData: metaLookup(nsMetaData())}},
		{&EncodeOptions{MetaData: metaLookup(nsMetaData()), NamespaceArray: nsOthers}, nil},
	} {
		b, err := Encode(nm, o.enc)
		require.NoError(t, err)
		got, err := Decode(b, o.dec)
		require.NoError(t, err)
		require.Equal(t, nsNode(2), got.Messages[0].Fields[0].Value.Value.Value())
	}
}

// TestNamespacesBad: a field with a namespace that the DataSetMetaData does not
// have is sent as Bad_EncodingError, and a body that is not one of its type is
// malformed.
func TestNamespacesBad(t *testing.T) {
	md := nsMetaData(&ua.FieldMetaData{Name: "n", BuiltInType: uint8(ua.TypeIDNodeID), ValueRank: -1}, &ua.FieldMetaData{Name: "i", BuiltInType: uint8(ua.TypeIDInt32), ValueRank: -1})
	opts := &EncodeOptions{MetaData: metaLookup(md), NamespaceArray: nsOurs}
	for _, enc := range []message.FieldEncoding{message.FieldEncodingVariant, message.FieldEncodingDataValue} {
		b, err := Encode(&message.NetworkMessage{Messages: []*message.DataSetMessage{keyFrame(enc, vf(0, nsNode(1)), vf(1, int32(7)))}}, opts)
		require.NoError(t, err)
		got, err := Decode(b, &DecodeOptions{MetaData: metaLookup(md), NamespaceArray: nsOurs})
		require.NoError(t, err)
		f := got.Messages[0].Fields
		if enc == message.FieldEncodingVariant {
			require.Equal(t, ua.StatusBadEncodingError, f[0].Value.Value.Value())
		} else {
			require.Equal(t, ua.StatusBadEncodingError, f[0].Value.Status)
			require.Nil(t, f[0].Value.Value.Value())
		}
		require.Equal(t, int32(7), f[1].Value.Value.Value())
	}
	_, err := Encode(&message.NetworkMessage{Messages: []*message.DataSetMessage{keyFrame(message.FieldEncodingVariant, nil)}}, opts)
	require.NoError(t, err)

	bad := &ua.ExtensionObject{EncodingMask: ua.ExtensionObjectBinary, TypeID: &ua.ExpandedNodeID{NodeID: ua.NewNumericNodeID(1, 47001)}, RawBody: []byte{1}}
	b, err := Encode(&message.NetworkMessage{Messages: []*message.DataSetMessage{keyFrame(message.FieldEncodingVariant, vf(0, nsNode(1)), vf(1, bad))}}, nil)
	require.NoError(t, err)
	_, err = Decode(b, &DecodeOptions{MetaData: metaLookup(md), NamespaceArray: nsOurs})
	require.ErrorIs(t, err, ErrMalformed)
	require.ErrorContains(t, err, "field 1")
}

// TestNamespacesRawData: the DataTypes of the DataSetMetaData have the indexes
// of its Namespaces, the types that are registered for them those here.
func TestNamespacesRawData(t *testing.T) {
	thing := func(x int32) *ua.ExtensionObject { return ua.NewExtensionObject(&nsThing{X: x}) }
	desc := &ua.StructureDescription{DataTypeID: ua.NewNumericNodeID(1, 47000), StructureDefinition: &ua.StructureDefinition{DefaultEncodingID: ua.NewNumericNodeID(1, 47001),
		Fields: []*ua.StructureField{sfield("X", ns0(6)), sfield("Inner", ns0(22))}}}
	unregistered := &ua.StructureDescription{DataTypeID: ua.NewNumericNodeID(2, 47000), StructureDefinition: &ua.StructureDefinition{DefaultEncodingID: ua.NewNumericNodeID(2, 47001),
		Fields: []*ua.StructureField{sfield("X", ns0(6))}}}
	for name, tc := range map[string]struct {
		dt   *ua.NodeID
		desc []*ua.StructureDescription
	}{
		"its encoding": {ua.NewNumericNodeID(1, 47001), nil},
		"its StructureDefinition": {desc.DataTypeID, []*ua.StructureDescription{{DataTypeID: desc.DataTypeID,
			StructureDefinition: &ua.StructureDefinition{DefaultEncodingID: ua.NewNumericNodeID(1, 47001)}}}},
	} {
		t.Run(name, func(t *testing.T) {
			md := nsMetaData(rawStruct(tc.dt))
			md.StructureDataTypes = tc.desc
			opts := &DecodeOptions{MetaData: metaLookup(md), NamespaceArray: nsOurs}
			nm := &message.NetworkMessage{Messages: []*message.DataSetMessage{keyFrame(message.FieldEncodingRawData, vf(0, thing(5)))}}
			b, err := Encode(nm, &EncodeOptions{MetaData: metaLookup(md), NamespaceArray: nsOurs})
			require.NoError(t, err)
			got, err := Decode(b, opts)
			require.NoError(t, err)
			eo := got.Messages[0].Fields[0].Value.Value.Value().(*ua.ExtensionObject)
			require.True(t, nsThingID.Equal(eo.TypeID.NodeID), "%v", eo.TypeID)
			require.Equal(t, int32(5), eo.Value.(*nsThing).X)
			_, err = Decode(b[:len(b)-3], opts)
			require.ErrorIs(t, err, ErrMalformed)
		})
	}

	// A type that is described and not registered keeps its body.
	md := nsMetaData(rawStruct(unregistered.DataTypeID))
	md.StructureDataTypes = []*ua.StructureDescription{unregistered}
	opts := &DecodeOptions{MetaData: metaLookup(md), NamespaceArray: append(nsOurs[:3:3], "urn:other")}
	got, err := Decode(h(t, "01 03 05000000"), opts)
	require.NoError(t, err)
	eo := got.Messages[0].Fields[0].Value.Value.Value().(*ua.ExtensionObject)
	require.Equal(t, ua.NewNumericNodeID(3, 47001), eo.TypeID.NodeID)
	require.Equal(t, h(t, "05000000"), eo.RawBody)
	// Neither described nor registered, of a namespace that is not here.
	md.StructureDataTypes = nil
	_, err = Decode(h(t, "01 03 05000000"), &DecodeOptions{MetaData: metaLookup(md), NamespaceArray: nsOurs})
	require.ErrorIs(t, err, ErrUnsupported)
	// A delta frame.
	md = nsMetaData(&ua.FieldMetaData{Name: "i", BuiltInType: uint8(ua.TypeIDInt32), ValueRank: -1}, rawStruct(ua.NewNumericNodeID(1, 47001)))
	nm := &message.NetworkMessage{Messages: []*message.DataSetMessage{{Type: message.DataSetMessageDeltaFrame, Valid: true, FieldEncoding: message.FieldEncodingRawData, Fields: []*message.Field{vf(1, thing(9))}}}}
	b, err := Encode(nm, &EncodeOptions{MetaData: metaLookup(md), NamespaceArray: nsOurs})
	require.NoError(t, err)
	got, err = Decode(b, &DecodeOptions{MetaData: metaLookup(md), NamespaceArray: nsOurs})
	require.NoError(t, err)
	require.Equal(t, int32(9), got.Messages[0].Fields[0].Value.Value.Value().(*ua.ExtensionObject).Value.(*nsThing).X)
}

// FuzzNamespaces decodes arbitrary DataSetMessages with the indexes of a
// DataSetMetaData mapped, and encodes what it accepts again. Neither may panic.
func FuzzNamespaces(f *testing.F) {
	desc := &ua.StructureDescription{DataTypeID: ua.NewNumericNodeID(1, 47000), StructureDefinition: &ua.StructureDefinition{DefaultEncodingID: ua.NewNumericNodeID(1, 47001)}}
	md := nsMetaData(rawStruct(desc.DataTypeID), &ua.FieldMetaData{Name: "i", BuiltInType: uint8(ua.TypeIDInt32), ValueRank: -1})
	md.StructureDataTypes = []*ua.StructureDescription{desc}
	enc := &EncodeOptions{MetaData: metaLookup(md), NamespaceArray: nsOurs}
	for _, e := range []message.FieldEncoding{message.FieldEncodingVariant, message.FieldEncodingRawData, message.FieldEncodingDataValue} {
		b, err := Encode(&message.NetworkMessage{Messages: []*message.DataSetMessage{keyFrame(e, vf(0, ua.NewExtensionObject(&nsThing{Inner: ua.NewExtensionObject(&nsThing{})})), vf(1, int32(7)))}}, enc)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		nm, err := Decode(b, &DecodeOptions{MetaData: metaLookup(md), NamespaceArray: nsOurs})
		if err == nil {
			_, _ = Encode(nm, enc)
		}
	})
}
