// SPDX-License-Identifier: MIT

package fxmethod

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/methodargs"
	"github.com/otfabric/go-opcua/ua"
)

// TestPack: values that are not those of the contract panic.
func TestPack(t *testing.T) {
	require.Equal(t, []*ua.Variant{ua.MustVariant("urn:x")}, methodargs.Pack(ControlGroupTypeEstablishControl, false, "urn:x"))
	require.Panics(t, func() { methodargs.Pack(ControlGroupTypeEstablishControl, false, int32(1)) })
	require.Panics(t, func() { methodargs.Pack(ControlGroupTypeEstablishControl, false) })
}

// TestPack_NilElements: nil elements of the array fields of a caller pack
// and encode, they do not panic.
func TestPack_NilElements(t *testing.T) {
	for _, a := range []interface{ Pack() []*ua.Variant }{
		&AutomationComponentTypeCloseConnectionsInput{ConnectionEndpoints: []*ua.NodeID{nil}},
		&AutomationComponentTypeEstablishConnectionsInput{AssetVerifications: []*ua.ExtensionObject{nil}},
		&AutomationComponentTypeEstablishConnectionsOutput{AssetVerificationResults: []*ua.ExtensionObject{nil}},
		&FxAssetTypeVerifyAssetInput{ExpectedVerificationVariables: []*ua.KeyValuePair{nil}},
		&ConnectionManagerConfigurationTypeCloseAndUpdateOutput{ConfigurationObjects: []*ua.NodeID{nil}},
	} {
		require.NotPanics(t, func() {
			for _, v := range a.Pack() {
				_, err := ua.Encode(v)
				require.NoError(t, err, "%T", a)
			}
		}, "%T", a)
	}
}
