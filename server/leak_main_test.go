// SPDX-License-Identifier: MIT

package server

import (
	"testing"

	"github.com/otfabric/go-opcua/internal/testutil/leakcheck"
)

// TestMain fails the test binary if goroutines of this module are still
// running after all tests finished (a Close that did not stop everything).
//
// A commit of an event waits for its delivery (waitForCommits), so that a
// test reads the events of a change right after it.
func TestMain(m *testing.M) {
	waitForCommits = true
	leakcheck.Main(m)
}
