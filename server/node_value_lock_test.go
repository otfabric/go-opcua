// SPDX-License-Identifier: MIT

package server

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

// TestSetAttribute_ValueFuncUsesNode: the value function of the application may
// use its node, also while the Value is set.
func TestSetAttribute_ValueFuncUsesNode(t *testing.T) {
	for _, bits := range []ua.AccessLevelType{0, ua.AccessLevelTypeSemanticChange} {
		srv := newTestServer()
		ns := NewNodeNameSpace(srv, "urn:test:value-lock")
		newNode := func(name string) *Node {
			var n *Node
			n = NewVariableNode(ua.NewStringNodeID(ns.ID(), name), name, ValueFunc(func() *ua.DataValue {
				_ = n.AccessStatus(ua.AccessLevelTypeCurrentRead)
				return DataValueFromValue(int32(1))
			}))
			ns.AddNode(n)
			require.NoError(t, n.SetAttribute(ua.AttributeIDAccessLevel, DataValueFromValue(byte(ua.AccessLevelTypeCurrentRead|ua.AccessLevelTypeCurrentWrite|bits))))
			return n
		}
		n, other := newNode("x"), newNode("y")
		done := make(chan error, 1)
		go func() {
			err := n.SetAttribute(ua.AttributeIDValue, DataValueFromValue("another type"))
			if err == nil {
				err = ua.StatusBadUnexpectedError
			}
			if err == ua.StatusBadTypeMismatch {
				err = n.SetAttribute(ua.AttributeIDValue, DataValueFromValue(int32(2)))
			}
			other.setOtherValue(DataValueFromValue("another type"), other.applicationValue)
			done <- err
		}()
		select {
		case err := <-done:
			require.NoError(t, err)
		case <-time.After(10 * time.Second):
			t.Fatal("the value function waits for its node")
		}
		require.Equal(t, int32(2), n.Value().Value.Value())
		require.Equal(t, "another type", other.Value().Value.Value())
	}
}
