// SPDX-License-Identifier: MIT

//go:build race

package sks

// raceEnabled: the race detector changes what allocates, so allocation counts
// are not those of a build without it.
const raceEnabled = true
