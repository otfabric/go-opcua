// SPDX-License-Identifier: MIT

package fxserver

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/otfabric/go-opcua/ua"
)

// TestQosKey: elements of a DatagramQos are told apart by type and fields;
// a nil ExtensionObject has no body.
func TestQosKey(t *testing.T) {
	t.Parallel()
	tx := func(l string) *ua.ExtensionObject {
		return ua.NewExtensionObject(&ua.TransmitQosPriorityDataType{PriorityLabel: l})
	}
	assert.Nil(t, eoBody(nil))
	assert.Equal(t, qosKey(tx("a")), qosKey(tx("a")))
	assert.NotEqual(t, qosKey(tx("a")), qosKey(tx("b")))
	assert.NotEqual(t, qosKey(tx("a")), qosKey(ua.NewExtensionObject(&ua.ReceiveQosPriorityDataType{PriorityLabel: "a"})))
	assert.NotEqual(t, qosKey(nil), qosKey(tx("")))
}
