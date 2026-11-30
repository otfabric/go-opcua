// SPDX-License-Identifier: MIT

package uadp

import (
	"testing"

	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/ua"
)

// FuzzDecode feeds arbitrary bytes to Decode, with the DataSetMetaData of the
// RawData golden vector and the keys of the open62541 vector, and encodes
// whatever it accepts again. Neither may panic.
func FuzzDecode(f *testing.F) {
	var md *ua.DataSetMetaDataType
	for _, g := range goldenVectors() {
		f.Add(h(f, g.hex))
		if g.md != nil {
			md = g.md
		}
	}
	f.Add(unhex(f, o6Header+o6PayloadEnc+o6Sig))
	f.Add(unhex(f, o6HeaderNoSec+o6PayloadDec))
	// DataSetMessages without PayloadHeader, at the positions below.
	f.Add(h(f, "01 01 0100 06 01000000 01 0100 06 02000000 01 0100 06 03000000"))
	f.Add([]byte{0x41, 0x02, 0x01, 0x00, 0x02, 0x00, 0x05, 0x00, 0x03, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00})
	f.Add([]byte{0x91, 0x80, 0x08, 0x01, 0x02, 0x05, 0x00, 0x0a, 0x00})
	// ActionMetaData, ActionResponder and PubSubConnection announcements.
	for _, d := range []*message.Discovery{
		{Type: message.DiscoveryActionMetaData, DataSetWriterID: 100, ActionTargets: []*ua.ActionTargetDataType{{ActionTargetID: 1, Name: "Add"}},
			RequestMetaData: &ua.DataSetMetaDataType{Name: "Calc"}, MetaData: &ua.DataSetMetaDataType{Name: "Calc"},
			ActionMethods: []*ua.ActionMethodDataType{{ObjectID: ua.NewStringNodeID(1, "o"), MethodID: ua.NewStringNodeID(1, "m")}}},
		{Type: message.DiscoveryActionResponder, Connections: []*ua.PubSubConnectionDataType{{Name: "c", WriterGroups: []*ua.WriterGroupDataType{{Name: "g"}}}}},
		{Type: message.DiscoveryPubSubConnection, Connections: []*ua.PubSubConnectionDataType{{Name: "c", WriterGroups: []*ua.WriterGroupDataType{{Name: "g", DataSetWriters: []*ua.DataSetWriterDataType{{Name: "w"}}}}}}},
		{Type: message.DiscoveryPubSubConnection, Layout: message.DiscoveryLayoutDotNet, Connections: []*ua.PubSubConnectionDataType{{Name: "c"}}},
	} {
		b, err := Encode(discoveryNM(d), nil)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}

	ks := zeroKeys(testPolicy{})
	opts := &DecodeOptions{
		MetaData: metaLookup(md),
		Security: requireSecurity(ua.MessageSecurityModeNone, ks),
	}
	// Where Decode finds the DataSetMessages does not depend on the bytes.
	positions := []MessagePosition{{DataSetOffset: 9, DataSetWriterID: 2}, {}, {DataSetOffset: 17, DataSetWriterID: 3, MetaData: md}, {DataSetOffset: 0xffff}}
	failed := map[int]bool{}
	layout := *opts
	layout.Layout = func(*message.NetworkMessage) []MessagePosition { return positions }
	layout.MessageError = func(i int, _ uint16, err error) { failed[i] = err != nil }
	f.Fuzz(func(t *testing.T, b []byte) {
		clear(failed)
		if nm, err := Decode(b, &layout); err == nil && nm.Type == message.NetworkMessageDataSet && nm.Action == nil && nm.Chunk == nil &&
			nm.UADPMask&ua.UADPNetworkMessageContentMaskPayloadHeader == 0 {
			if len(nm.Messages) != len(positions) {
				t.Fatalf("%d DataSetMessages for %d positions", len(nm.Messages), len(positions))
			}
			for i, m := range nm.Messages {
				if (m == nil) != failed[i] {
					t.Fatalf("position %d: message %v, failed %v", i, m, failed[i])
				}
			}
			if len(failed) == 0 {
				_, _ = Encode(nm, &EncodeOptions{MetaData: metaLookup(md)})
			}
		}
		nm, err := Decode(b, opts)
		if err != nil {
			return
		}
		_, _ = Encode(nm, &EncodeOptions{MetaData: metaLookup(md)})
		for _, m := range nm.Messages {
			if m.FieldEncoding == message.FieldEncodingRawData && len(m.Fields) > len(md.Fields) {
				t.Fatalf("%d RawData fields for %d in the metadata", len(m.Fields), len(md.Fields))
			}
		}
	})
}

// FuzzRawData decodes arbitrary RawData fields with arbitrary DataSetMetaData,
// which a reader takes from the network, and encodes the result again: what
// Encode writes decodes to the same.
func FuzzRawData(f *testing.F) {
	for _, typ := range []*ua.NodeID{rawInner, rawOpts, rawUnion, rawFlags} {
		md, err := ua.Encode(withField(rawStruct(typ)))
		if err != nil {
			f.Fatal(err)
		}
		for _, s := range []string{rawInnerRaw, "02000000 00000000 000000 05 0600", "02000000" + rawInnerRaw, "02000000 0102 02000000 0304"} {
			f.Add(md, h(f, s))
		}
	}
	for _, g := range goldenVectors() {
		if g.md != nil {
			md, err := ua.Encode(g.md)
			if err != nil {
				f.Fatal(err)
			}
			f.Add(md, h(f, g.hex)[2:])
		}
	}
	f.Fuzz(func(t *testing.T, mdBytes, fields []byte) {
		md := new(ua.DataSetMetaDataType)
		if _, err := ua.Decode(mdBytes, md); err != nil {
			return
		}
		_ = CheckRawData(md)
		opts := &DecodeOptions{MetaData: metaLookup(md)}
		nm, err := Decode(append([]byte{0x01, 0x03}, fields...), opts)
		if err != nil {
			return
		}
		b, err := Encode(nm, &EncodeOptions{MetaData: metaLookup(md)})
		if err != nil {
			return
		}
		again, err := Decode(b, opts)
		if err != nil {
			t.Fatalf("decode of % x: %v", b, err)
		}
		c, err := Encode(again, &EncodeOptions{MetaData: metaLookup(md)})
		if err != nil || string(b) != string(c) {
			t.Fatalf("% x encodes again to % x, %v", b, c, err)
		}
	})
}
