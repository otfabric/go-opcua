// SPDX-License-Identifier: MIT

package fxserver

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/otfabric/go-opcua/ua"
)

// TestEOBody: an ExtensionObject that is not there has no body.
func TestEOBody(t *testing.T) {
	t.Parallel()
	assert.Nil(t, eoBody(nil))
	v := &ua.TransmitQosPriorityDataType{}
	assert.Same(t, v, eoBody(ua.NewExtensionObject(v)))
}
