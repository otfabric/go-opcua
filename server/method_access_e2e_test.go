// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// TestCall_ObjectAccessE2E: the RolePermissions and the AccessRestrictions of the
// Object of a Call, for a Method that two Objects share, over the wire (OPC
// 10000-3 §8.55, §8.56).
func TestCall_ObjectAccessE2E(t *testing.T) {
	var one, two, m *server.Node
	f := newEnforcement(t, func(f *enforcement) {
		one, two, m = f.node("one", ua.NodeClassObject), f.node("two", ua.NodeClassObject), f.node("start", ua.NodeClassMethod)
		for _, o := range []*server.Node{one, two} {
			o.AddRef(m, id.HasComponent, true)
			f.srv.RegisterMethod(o.ID(), m.ID(), func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
				return nil, ua.StatusOK
			})
		}
		permit(t, m, ua.RoleAnonymous, ua.PermissionTypeCall)
	}, server.WithAccessController(server.NewRBACAccessController(nil)))
	anonymous, bob := f.client(t, ""), f.client(t, "bob")
	require.Equal(t, ua.StatusOK, call(t, anonymous, two.ID(), m.ID()).StatusCode)

	permit(t, two, ua.RoleOperator, ua.PermissionTypeCall)
	require.Equal(t, ua.StatusBadUserAccessDenied, call(t, anonymous, two.ID(), m.ID()).StatusCode)
	require.Equal(t, ua.StatusOK, call(t, bob, two.ID(), m.ID()).StatusCode)
	require.Equal(t, ua.StatusOK, call(t, anonymous, one.ID(), m.ID()).StatusCode)

	restrict(t, two, ua.AccessRestrictionTypeEncryptionRequired)
	require.Equal(t, ua.StatusBadSecurityModeInsufficient, call(t, bob, two.ID(), m.ID()).StatusCode)
	require.Equal(t, ua.StatusBadSecurityModeInsufficient, call(t, f.secured(t, ua.MessageSecurityModeSign, "bob"), two.ID(), m.ID()).StatusCode)
	require.Equal(t, ua.StatusOK, call(t, f.secured(t, signAndEncrypt, "bob"), two.ID(), m.ID()).StatusCode)
	require.Equal(t, ua.StatusOK, call(t, bob, one.ID(), m.ID()).StatusCode)
}
