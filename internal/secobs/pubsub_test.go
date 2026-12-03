// SPDX-License-Identifier: MIT

package secobs_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/secobs"
)

// TestPubSubObserved: without the hook of package pubsub (not linked here)
// a runtime counts as observed, so that what is reported stays as it was;
// with it, the hook decides.
func TestPubSubObserved(t *testing.T) {
	require.Nil(t, secobs.PubSubHasObserver, "package pubsub is not linked into this test")
	require.True(t, secobs.PubSubObserved("runtime"))

	secobs.PubSubHasObserver = func(rt any) bool { return rt == "observed" }
	defer func() { secobs.PubSubHasObserver = nil }()
	require.True(t, secobs.PubSubObserved("observed"))
	require.False(t, secobs.PubSubObserved("runtime"))
}
