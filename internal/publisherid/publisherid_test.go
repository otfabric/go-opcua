// SPDX-License-Identifier: MIT

package publisherid

import (
	"net"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

func TestFromInterfaces(t *testing.T) {
	t.Parallel()
	ifs := []net.Interface{
		{Name: "lo"},
		{Name: "null", HardwareAddr: make(net.HardwareAddr, 6)},
		{Name: "infiniband", HardwareAddr: make(net.HardwareAddr, 20)},
		{Name: "container", HardwareAddr: net.HardwareAddr{0x02, 0x42, 0xac, 0x11, 0, 2}},
		{Name: "group", HardwareAddr: net.HardwareAddr{0x01, 0, 0x5e, 0, 0, 1}},
		{Name: "eth0", HardwareAddr: net.HardwareAddr{0x00, 0x1b, 0x21, 1, 2, 3}},
		{Name: "eth1", HardwareAddr: net.HardwareAddr{0x00, 0x1b, 0x21, 4, 5, 6}},
	}
	id, ok := FromInterfaces(ifs, 4840)
	require.True(t, ok)
	b, err := ua.Encode(id)
	require.NoError(t, err)
	require.Equal(t, []byte{0x00, 0x1b, 0x21, 1, 2, 3, 0xe8, 0x12}, b)
	_, ok = FromInterfaces(ifs[:5], 4840)
	require.False(t, ok)
}
