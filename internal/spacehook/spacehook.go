// SPDX-License-Identifier: MIT

// Package spacehook lets the modules of the server ask a NameSpace as the
// server's own code does: a NameSpace of the application through the
// server's data executor, with a deadline (callback isolation, WS4b), not
// on the module's goroutine under its locks.
package spacehook

// Space returns the NameSpace at index idx of srv, a *server.Server, as the
// library asks it (a server.NameSpace). Package server sets it.
var Space func(srv any, idx int) (any, error)
