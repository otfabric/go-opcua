// SPDX-License-Identifier: MIT

//go:build race

package server

// raceEnabled: the race detector drops values that sync.Pool is given, so
// allocation counts are not those of a build without it.
const raceEnabled = true
