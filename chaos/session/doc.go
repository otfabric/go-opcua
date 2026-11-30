// SPDX-License-Identifier: MIT

// Package session holds the chaos and parallelism tests of what a server does
// for the sessions it serves in parallel: the access rights of a session that
// change while it reads and subscribes, the serial Methods, the expiry of
// issued tokens during a call, subscriptions that move between sessions with
// Publish requests in flight, durable subscriptions of a client that is lost,
// and Browse in a View while the address space changes.
//
// The package contains only tests. They talk from the Go client to the Go
// server over TCP and are meant to be run with the race detector:
//
//	go test -race ./chaos/session/
//
// # Invariants
//
//   - no panic, no data race, no deadlock (a watchdog guards every call), no
//     goroutine leak
//   - a value written while a session may not read it never reaches that
//     session, by Read or by a subscription, also after the right is back
//   - while the handler of a serial Method runs no other one runs, and no
//     Write is applied; a client that goes away while its call waits or runs
//     does not hold up the calls of others
//   - a subscription that moves between sessions delivers every value once and
//     in order, and what a lost connection took is available for Republish
//   - a page of a Browse in a View has only References of that View, and the
//     References that do not change are returned exactly once
//
// # Knobs
//
// CHAOS_SEED, CHAOS_DURATION and CHAOS_LOG as in package chaos.
package session
