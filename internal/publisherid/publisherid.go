// SPDX-License-Identifier: MIT

// Package publisherid creates the default PublisherId of a PubSub application:
// "it is recommended to set the first 6 bytes with the MAC address of one of the
// network interfaces and to set the two remaining bytes to the OPC UA Server port
// of the OPC UA Application" (OPC 10000-14 §6.2.7.1).
package publisherid

import (
	"encoding/binary"
	"net"
)

// FromInterfaces returns a PublisherId whose first 6 bytes are the MAC address of
// the first of ifs with a globally unique one, which a locally administered
// address is not, and whose other bytes are port. The bytes are those of the
// encoded UInt64, "encoded with the least significant byte first" (OPC 10000-6
// §5.2.2.2): the library's reading, as no clause gives an order. It returns
// false if no interface has such an address.
func FromInterfaces(ifs []net.Interface, port uint16) (uint64, bool) {
	for _, i := range ifs {
		a := i.HardwareAddr
		if len(a) != 6 || a[0]&3 != 0 || [6]byte(a) == [6]byte{} {
			continue
		}
		b := binary.LittleEndian.AppendUint16(append(make([]byte, 0, 8), a...), port)
		return binary.LittleEndian.Uint64(b), true
	}
	return 0, false
}
