// SPDX-License-Identifier: MIT

//go:build race

package main

// raceEnabled: the inventory takes minutes under the race detector; the
// plain test run checks it.
const raceEnabled = true
