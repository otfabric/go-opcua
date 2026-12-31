// SPDX-License-Identifier: MIT

package ua

import (
	"fmt"
	"reflect"

	"github.com/otfabric/go-opcua/internal/callback"
)

// svcreg contains all known service request/response objects.
var svcreg = NewTypeRegistry()

// RegisterService registers a new service object type.
// It panics if the type or the id is already registered.
func RegisterService(typeID uint16, v interface{}) {
	if err := svcreg.Register(NewFourByteNodeID(0, typeID), v); err != nil {
		panic("Service " + err.Error())
	}
}

// ServiceTypeID returns the id of the service object type as
// registered with RegisterService. If the service object is not
// known the function returns 0.
func ServiceTypeID(v interface{}) uint16 {
	id := svcreg.lookup(reflect.TypeOf(v))
	if id == nil {
		return 0
	}
	return uint16(id.IntID())
}

func DecodeService(b []byte) (*ExpandedNodeID, interface{}, error) {
	typeID, v, _, err := DecodeServiceMemory(b)
	return typeID, v, err
}

// DecodeServiceMemory is DecodeService that also returns about how many bytes
// of memory the decoded service object holds: the length of b, which bounds
// its strings and byte strings, and the memory the decoder counted for the
// elements of its arrays and for its values that may nest (Variant,
// DataValue, DiagnosticInfo, ExtensionObject), which is at most 16 bytes for
// each byte of b and 16 MiB more. The objects that decode themselves (NodeId,
// QualifiedName and the like) count only with their bytes in b.
func DecodeServiceMemory(b []byte) (*ExpandedNodeID, any, int, error) {
	typeID := new(ExpandedNodeID)
	n, err := typeID.Decode(b)
	if err != nil {
		return nil, nil, 0, err
	}
	b = b[n:]

	v := svcreg.New(typeID.NodeID)
	if v == nil {
		return nil, nil, 0, StatusBadServiceUnsupported
	}

	depth := traceDepth(0)
	if depth != 0 {
		callback.DefaultLogger().Debug("decoding service", "type", fmt.Sprintf("%T", v), "bytes", len(b))
	}

	left := decodeBudget(len(b))
	budget := *left
	val := reflect.ValueOf(v)
	_, err = decode(b, val, depth, left)
	return typeID, v, n + len(b) + (budget-*left)*budgetUnit, err
}
