// SPDX-License-Identifier: MIT

package ua

import (
	"encoding/base64"
	"fmt"
	"strconv"

	"github.com/otfabric/go-opcua/errors"
)

// AppendText appends the text of the NodeId, as String returns it, to b and
// returns the extended slice. It appends nothing for a nil NodeId. It
// implements encoding.TextAppender.
//
// Unlike String it allocates nothing when b has the room, except for a GUID:
// a map with NodeId strings as its keys is read with m[string(text)].
func (n *NodeID) AppendText(b []byte) ([]byte, error) {
	if n == nil {
		return b, nil
	}
	var kind byte
	switch n.Type() {
	case NodeIDTypeTwoByte, NodeIDTypeFourByte, NodeIDTypeNumeric:
		kind = 'i'
	case NodeIDTypeString:
		kind = 's'
	case NodeIDTypeGUID:
		kind = 'g'
	case NodeIDTypeByteString:
		kind = 'b'
	default:
		return b, fmt.Errorf("%w: invalid node id type: %d", errors.ErrInvalidNodeID, n.Type())
	}
	if n.ns != 0 {
		b = append(b, "ns="...)
		b = strconv.AppendUint(b, uint64(n.ns), 10)
		b = append(b, ';')
	}
	b = append(b, kind, '=')
	switch kind {
	case 'i':
		b = strconv.AppendUint(b, uint64(n.nid), 10)
	case 's':
		b = append(b, n.bid...)
	case 'g':
		b = append(b, n.StringID()...)
	default:
		b = base64.StdEncoding.AppendEncode(b, n.bid)
	}
	return b, nil
}
