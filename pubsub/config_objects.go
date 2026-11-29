// SPDX-License-Identifier: MIT

package pubsub

import (
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/otfabric/go-opcua/internal/extobj"
	"github.com/otfabric/go-opcua/ua"
)

// structureOf returns the structure of an ExtensionObject of the
// configuration, nil for one that is absent or null; path is the path of its
// field. What holds something that is not a structure of a known type is
// refused: it is configured, and the runtime would not do what it asks for.
func structureOf(path string, eo *ua.ExtensionObject) (any, error) {
	if extobj.Absent(eo) {
		return nil, nil
	}
	v, problem := extobj.Structure(eo)
	if problem != "" {
		return nil, configErr(path, "%s: %s", extobj.TypeID(eo), problem)
	}
	return v, nil
}

// notSupported refuses a structure that is known and not for its place.
func notSupported(path string, eo *ua.ExtensionObject, why string) error {
	return configErr(path, "%s: a %s %s", extobj.TypeID(eo), typeName(eo.Value), why)
}

func typeName(v any) string { return strings.TrimPrefix(fmt.Sprintf("%T", v), "*ua.") }

// supportedMessageSettings are the MessageSettings the runtime executes, by
// the kind of the component: the subtypes of WriterGroupMessageDataType,
// DataSetWriterMessageDataType and DataSetReaderMessageDataType of the UADP
// (Part 14 §6.3.1) and the JSON message mapping (§6.3.2). A ReaderGroup has
// none: both define no parameters for it (§6.3.1.2, §6.3.2.2).
var supportedMessageSettings = map[ComponentKind][]reflect.Type{
	KindWriterGroup: {
		reflect.TypeFor[*ua.UADPWriterGroupMessageDataType](),
		reflect.TypeFor[*ua.JSONWriterGroupMessageDataType](),
	},
	KindDataSetWriter: {
		reflect.TypeFor[*ua.UADPDataSetWriterMessageDataType](),
		reflect.TypeFor[*ua.JSONDataSetWriterMessageDataType](),
	},
	KindReaderGroup: {},
	KindDataSetReader: {
		reflect.TypeFor[*ua.UADPDataSetReaderMessageDataType](),
		reflect.TypeFor[*ua.JSONDataSetReaderMessageDataType](),
	},
}

// messageSettingsOf returns the MessageSettings eo of a component, nil without:
// the defaults of the library then apply. path is the path of the component.
// "If no concrete subtype is defined for the message mapping, the field shall
// be null" (Part 14 §6.2.6.7.1, §6.2.4.5.1, §6.2.8.2.1, §6.2.9.13.1): anything
// else than a supported type is refused, as TransportSettings are
// (checkTransportSettings).
func messageSettingsOf(path string, kind ComponentKind, eo *ua.ExtensionObject) (any, error) {
	path += ": MessageSettings"
	v, err := structureOf(path, eo)
	if v == nil || err != nil {
		return nil, err
	}
	if !slices.Contains(supportedMessageSettings[kind], reflect.TypeOf(v)) {
		return nil, notSupported(path, eo, fmt.Sprintf("is not supported for a %s", kind))
	}
	return v, nil
}

// networkAddressOf returns the URL and the NetworkInterface of a
// NetworkAddressDataType, of which the runtime knows the
// NetworkAddressUrlDataType (Part 14 §6.2.7.5.3); ok is false without an
// Address. path is the path of the field.
func networkAddressOf(path string, eo *ua.ExtensionObject) (url, iface string, ok bool, err error) {
	v, err := structureOf(path, eo)
	if v == nil || err != nil {
		return "", "", false, err
	}
	a, isURL := v.(*ua.NetworkAddressURLDataType)
	if !isURL {
		return "", "", false, configErr(path, "%s: must be a NetworkAddressUrlDataType, a %s is not supported", extobj.TypeID(eo), typeName(v))
	}
	return a.URL, a.NetworkInterface, true, nil
}
