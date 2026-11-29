// SPDX-License-Identifier: MIT

package pubsub

import (
	"fmt"
	"slices"

	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/ua"
)

// headerLayout are the values a header layout defines: "If a layout is
// selected, all affected parameters shall be set to the values defined for the
// layout" (Part 14 §6.2.6.6 and §6.2.9.8).
type headerLayout struct {
	enc encoding
	// pub are the DataTypes of the PublisherId, nil for any.
	pub []message.PublisherIDType
	// orderings are the values of DataSetOrdering, nil for any.
	orderings []ua.DataSetOrderingType
	// keyFrames is the KeyFrameCount, 0 for any.
	keyFrames uint32
	// networkMessage, dataSetMessage and field are the NetworkMessage,
	// DataSetMessage and DataSetField ContentMasks.
	networkMessage, dataSetMessage, field layoutMask
}

// layoutMask is the value of a ContentMask with the bits that are
// configurable.
type layoutMask struct{ value, free uint32 }

// anyMask is a ContentMask the layout does not affect.
var anyMask = layoutMask{free: ^uint32(0)}

func (m layoutMask) fits(v uint32) bool { return v&^m.free == m.value&^m.free }

// The JSON layouts leave MessageType, DataSetWriterName and WriterGroupName of
// the DataSetMessage header to the configuration.
const jsonLayoutFree = uint32(ua.JSONDataSetMessageContentMaskMessageType | ua.JSONDataSetMessageContentMaskDataSetWriterName |
	ua.JSONDataSetMessageContentMaskWriterGroupName)

// headerLayouts are the layouts of Part 14 Annex A. A configuration of another
// name is a custom one, which Annex A.1 allows.
var headerLayouts = map[string]headerLayout{
	// Tables A.2 and A.6.
	"http://opcfoundation.org/UA/PubSub-Layouts/UADP-Periodic-Fixed": {
		enc:            encUADP,
		pub:            []message.PublisherIDType{message.PublisherIDUInt16, message.PublisherIDUInt64},
		orderings:      []ua.DataSetOrderingType{ua.DataSetOrderingTypeAscendingWriterID, ua.DataSetOrderingTypeAscendingWriterIDSingle},
		keyFrames:      1,
		networkMessage: layoutMask{value: 0x3f},
		dataSetMessage: layoutMask{value: 0x24},
		field:          layoutMask{value: 0x20},
	},
	// Annex A.2.2.4 and A.2.2.7.
	"http://opcfoundation.org/UA/PubSub-Layouts/UADP-Dynamic": {
		enc:            encUADP,
		pub:            []message.PublisherIDType{message.PublisherIDUInt64},
		networkMessage: layoutMask{value: 0x41},
		dataSetMessage: layoutMask{value: 0x35},
		field:          anyMask,
	},
	// Tables A.16 and A.17.
	"http://opcfoundation.org/UA/PubSub-Layouts/JSON-Minimal": {
		enc:            encJSON,
		networkMessage: layoutMask{value: 0x4},
		dataSetMessage: layoutMask{value: 0x800},
		field:          layoutMask{value: 0x20},
	},
	// Tables A.18 and A.19.
	"http://opcfoundation.org/UA/PubSub-Layouts/JSON-DataSetMessage": {
		enc:            encJSON,
		networkMessage: layoutMask{value: 0x6},
		dataSetMessage: layoutMask{value: 0xd1d, free: jsonLayoutFree},
		field:          anyMask,
	},
	// Tables A.20 and A.21.
	"http://opcfoundation.org/UA/PubSub-Layouts/JSON-NetworkMessage": {
		enc: encJSON,
		networkMessage: layoutMask{value: 0xb, free: uint32(ua.JSONNetworkMessageContentMaskDataSetClassID |
			ua.JSONNetworkMessageContentMaskReplyTo | ua.JSONNetworkMessageContentMaskWriterGroupName)},
		dataSetMessage: layoutMask{value: 0xc1d, free: jsonLayoutFree},
		field:          anyMask,
	},
}

// layoutMismatch is the error of a parameter that has not the value of the
// layout.
func layoutMismatch(path, uri, parameter string, v any) error {
	return configErr(path, "%s %v is not the one of HeaderLayoutUri %s", parameter, v, uri)
}

// publisher checks the DataType of the PublisherId.
func (l headerLayout) publisher(path, uri string, v *ua.Variant) error {
	id, ok, _ := publisherIDOf(v)
	if ok && l.pub != nil && !slices.Contains(l.pub, id.Type) {
		return layoutMismatch(path, uri, "a PublisherId of DataType", id.Type)
	}
	return nil
}

// validateGroupLayout checks the parameters of a WriterGroup with a
// HeaderLayoutUri and its connection's PublisherId. "The header layouts only
// apply to NetworkMessages with DataSetMessages" (Annex A.1), not to Actions.
func validateGroupLayout(path string, enc encoding, pub *ua.Variant, wg *ua.WriterGroupDataType, pds dataSets) error {
	uri := wg.HeaderLayoutURI
	l, ok := headerLayouts[uri]
	if !ok {
		return nil
	}
	if l.enc != enc {
		return configErr(path, "HeaderLayoutUri %s is of another message mapping", uri)
	}
	if err := l.publisher(path, uri, pub); err != nil {
		return err
	}
	mask := uint32(DefaultUADPNetworkMessageContentMask)
	if enc == encJSON {
		mask = uint32(DefaultJSONNetworkMessageContentMask)
	}
	switch ms := eoValue(wg.MessageSettings).(type) {
	case *ua.UADPWriterGroupMessageDataType:
		mask = uint32(ms.NetworkMessageContentMask)
		if l.orderings != nil && !slices.Contains(l.orderings, ms.DataSetOrdering) {
			return layoutMismatch(path, uri, "DataSetOrdering", ms.DataSetOrdering)
		}
	case *ua.JSONWriterGroupMessageDataType:
		mask = uint32(ms.NetworkMessageContentMask)
	}
	if !l.networkMessage.fits(mask) {
		return layoutMismatch(path, uri, "NetworkMessageContentMask", mask)
	}
	for _, w := range wg.DataSetWriters {
		if err := validateWriterLayout(fmt.Sprintf("%s: writer %q", path, w.Name), enc, uri, w, pds); err != nil {
			return err
		}
	}
	return nil
}

// validateWriterLayout checks the parameters of a DataSetWriter of a
// WriterGroup with a HeaderLayoutUri.
func validateWriterLayout(path string, enc encoding, uri string, w *ua.DataSetWriterDataType, pds dataSets) error {
	l, ok := headerLayouts[uri]
	if !ok || pds[w.DataSetName] == dataSetAction {
		return nil
	}
	mask := uint32(DefaultUADPDataSetMessageContentMask)
	if enc == encJSON {
		mask = uint32(DefaultJSONDataSetMessageContentMask)
	}
	switch ms := eoValue(w.MessageSettings).(type) {
	case *ua.UADPDataSetWriterMessageDataType:
		mask = uint32(ms.DataSetMessageContentMask)
	case *ua.JSONDataSetWriterMessageDataType:
		mask = uint32(ms.DataSetMessageContentMask)
	}
	switch {
	case !l.dataSetMessage.fits(mask):
		return layoutMismatch(path, uri, "DataSetMessageContentMask", mask)
	case !l.field.fits(uint32(w.DataSetFieldContentMask)):
		return layoutMismatch(path, uri, "DataSetFieldContentMask", uint32(w.DataSetFieldContentMask))
	case l.enc == encJSON && pds[w.DataSetName] == dataSetEvents && w.DataSetFieldContentMask&^ua.DataSetFieldContentMaskRawData != 0:
		// "The value shall be 0 or 0x20 if the MessageType is ua-event"
		// (Tables A.19 and A.21).
		return layoutMismatch(path, uri, "DataSetFieldContentMask", uint32(w.DataSetFieldContentMask))
	case l.keyFrames != 0 && w.KeyFrameCount != l.keyFrames:
		return layoutMismatch(path, uri, "KeyFrameCount", w.KeyFrameCount)
	case l.dataSetMessage.free&uint32(ua.JSONDataSetMessageContentMaskMessageType) != 0 && w.KeyFrameCount != 1 &&
		mask&uint32(ua.JSONDataSetMessageContentMaskMessageType) == 0:
		// "If the KeyFrameCount is not 1, the MessageType bit shall be
		// true" (Tables A.19 and A.21).
		return configErr(path, "HeaderLayoutUri %s: KeyFrameCount %d needs the MessageType", uri, w.KeyFrameCount)
	}
	return nil
}

// validateReaderLayout checks the parameters of a DataSetReader with a
// HeaderLayoutUri. A parameter of value 0 is not configured: what the
// messages have is in their headers.
func validateReaderLayout(path string, enc encoding, r *ua.DataSetReaderDataType) error {
	uri := r.HeaderLayoutURI
	l, ok := headerLayouts[uri]
	if !ok {
		return nil
	}
	if l.enc != enc {
		return configErr(path, "HeaderLayoutUri %s is of another message mapping", uri)
	}
	if err := l.publisher(path, uri, r.PublisherID); err != nil {
		return err
	}
	var nm, dsm uint32
	switch ms := eoValue(r.MessageSettings).(type) {
	case *ua.UADPDataSetReaderMessageDataType:
		nm, dsm = uint32(ms.NetworkMessageContentMask), uint32(ms.DataSetMessageContentMask)
	case *ua.JSONDataSetReaderMessageDataType:
		nm, dsm = uint32(ms.NetworkMessageContentMask), uint32(ms.DataSetMessageContentMask)
	}
	field := uint32(r.DataSetFieldContentMask)
	switch {
	case nm != 0 && !l.networkMessage.fits(nm):
		return layoutMismatch(path, uri, "NetworkMessageContentMask", nm)
	case dsm != 0 && !l.dataSetMessage.fits(dsm):
		return layoutMismatch(path, uri, "DataSetMessageContentMask", dsm)
	case field != 0 && !l.field.fits(field):
		return layoutMismatch(path, uri, "DataSetFieldContentMask", field)
	case l.keyFrames != 0 && r.KeyFrameCount != 0 && r.KeyFrameCount != l.keyFrames:
		return layoutMismatch(path, uri, "KeyFrameCount", r.KeyFrameCount)
	}
	return nil
}
