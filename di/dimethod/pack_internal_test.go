// SPDX-License-Identifier: MIT

package dimethod

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/methodargs"
	"github.com/otfabric/go-opcua/ua"
)

// TestPack: values that are not those of the contract panic.
func TestPack(t *testing.T) {
	require.Equal(t, []*ua.Variant{ua.MustVariant("test")}, methodargs.Pack(LockingServicesTypeInitLock, false, "test"))
	require.Panics(t, func() { methodargs.Pack(LockingServicesTypeInitLock, false, int32(1)) })
	require.Panics(t, func() { methodargs.Pack(LockingServicesTypeInitLock, false) })
}
