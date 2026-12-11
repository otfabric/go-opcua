// SPDX-License-Identifier: MIT

package server

import (
	"github.com/otfabric/go-opcua/internal/callback"
)

// silentLogger is the logger without one of the application: it discards
// everything.
func silentLogger() *callback.Logger { return nil }
