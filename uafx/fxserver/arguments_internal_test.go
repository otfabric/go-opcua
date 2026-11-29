// SPDX-License-Identifier: MIT

package fxserver

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

// TestControlArguments: the handlers of a ControlGroup check the arguments
// the Call service checks before them (OPC 10000-4 §5.12.2.2).
func TestControlArguments(t *testing.T) {
	ctx := context.Background()
	c := &Connections{}
	for name, f := range map[string]func(context.Context, *controlGroup, []*ua.Variant) ([]*ua.Variant, ua.StatusCode){
		"EstablishControl": c.establishControl, "ReassignControl": c.reassignControl,
	} {
		_, sc := f(ctx, nil, nil)
		require.Equal(t, ua.StatusBadArgumentsMissing, sc, name)
		_, sc = f(ctx, nil, []*ua.Variant{ua.MustVariant(int32(1))})
		require.Equal(t, ua.StatusBadInvalidArgument, sc, name)
	}
	_, sc := c.releaseControl(ctx, nil, []*ua.Variant{ua.MustVariant("x")})
	require.Equal(t, ua.StatusBadTooManyArguments, sc)
}
