// SPDX-License-Identifier: MIT

// Package extobj tells what an ExtensionObject of a configuration holds. A
// nil Value does not mean that there is nothing: it is also what the binary
// decoder leaves of a type that is not registered, of a body without bytes,
// and of a TypeId without a body. The generic decoder keeps all of these;
// whoever executes a configuration decides here what is absent.
package extobj

import (
	"fmt"
	"reflect"

	"github.com/otfabric/go-opcua/ua"
)

// Absent reports whether eo holds nothing: no ExtensionObject, or the null
// ExtensionObject. "A null value for an ExtensionObject is encoded with a
// TypeId set to 'i=0' and the Encoding set to 0" (Part 6 §5.2.2.15). One with
// a TypeId, an Encoding, or a body is not absent, whether or not its body was
// decoded.
func Absent(eo *ua.ExtensionObject) bool {
	return eo == nil || nullID(eo.TypeID) && eo.EncodingMask == ua.ExtensionObjectEmpty && eo.Value == nil && len(eo.RawBody) == 0
}

func nullID(id *ua.ExpandedNodeID) bool {
	return id == nil || id.NamespaceURI == "" && id.ServerIndex == 0 &&
		(id.NodeID == nil || id.NodeID.String() == ua.NewTwoByteNodeID(0).String())
}

// TypeID returns the encoding TypeId of eo for a message.
func TypeID(eo *ua.ExtensionObject) string {
	if eo == nil || eo.TypeID == nil || eo.TypeID.NodeID == nil {
		return "no encoding TypeId"
	}
	s := "encoding TypeId "
	if eo.TypeID.ServerIndex != 0 {
		s += fmt.Sprintf("svr=%d;", eo.TypeID.ServerIndex)
	}
	if eo.TypeID.NamespaceURI != "" {
		s += "nsu=" + eo.TypeID.NamespaceURI + ";"
	}
	return s + eo.TypeID.NodeID.String()
}

// Structure returns the decoded structure of eo, which is not Absent, or why
// there is none: a type that is not known, a body that is missing or was not
// decoded, or a TypeId or Encoding that is not that of the structure, which
// would not be read back as it.
func Structure(eo *ua.ExtensionObject) (v any, problem string) {
	switch x := eo.Value.(type) {
	case nil:
		switch {
		case len(eo.RawBody) > 0:
			return nil, "a type that is not known, with a body that was not decoded"
		case nullID(eo.TypeID):
			return nil, "an encoding without a type"
		}
		return nil, "a type without a body"
	case []byte:
		return nil, "a type that is not known, with a body that was not decoded"
	case ua.XMLElement, *ua.XMLElement:
		return nil, "an XML body, which is not decoded"
	case *ua.DynamicStructure:
		// Decoded by its DataTypeDefinition: the fields are known, what
		// they ask for is not.
		return nil, "a type that is known by its DataTypeDefinition only"
	default:
		if p := reflect.ValueOf(x); p.Kind() == reflect.Pointer && p.IsNil() {
			return nil, "a type without a body"
		}
		want := ua.ExtensionObjectTypeID(x)
		switch {
		case eo.EncodingMask != ua.ExtensionObjectBinary:
			return nil, fmt.Sprintf("a %T with the encoding %d", x, eo.EncodingMask)
		case nullID(want):
			return nil, fmt.Sprintf("a %T, which is not registered", x)
		case eo.TypeID == nil || eo.TypeID.NodeID == nil || eo.TypeID.NamespaceURI != "" || eo.TypeID.ServerIndex != 0 ||
			eo.TypeID.NodeID.String() != want.NodeID.String():
			return nil, fmt.Sprintf("a %T with the TypeId of another type", x)
		}
		return x, ""
	}
}

// Rows returns the rows of a matrix of ExtensionObjects without the null
// ExtensionObjects that fill the shorter ones; none when v is no matrix.
func Rows(v *ua.Variant) [][]*ua.ExtensionObject {
	if v == nil {
		return nil
	}
	m, _ := v.Value().([][]*ua.ExtensionObject)
	out := make([][]*ua.ExtensionObject, len(m))
	for i, row := range m {
		for _, eo := range row {
			if !Absent(eo) {
				out[i] = append(out[i], eo)
			}
		}
	}
	return out
}
