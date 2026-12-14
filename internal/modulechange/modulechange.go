// SPDX-License-Identifier: MIT

// Package modulechange lets the modules of this module outside the package
// server (UAFX) announce the change of a Node as those of the server do: on
// another goroutine, so that the samples of the MonitoredItems, which call
// the application, are not taken with a lock of the module held.
package modulechange

import "github.com/otfabric/go-opcua/ua"

// NotifyLater announces the change of n of the server srv, a
// *server.Server, later: a change not announced yet is announced once, with
// the value n has then. The package server sets it.
var NotifyLater func(srv any, n *ua.NodeID)
