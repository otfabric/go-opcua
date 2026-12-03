// SPDX-License-Identifier: MIT

//go:build !race

package pubsub

// raceEnabled: see race_on_internal_test.go.
const raceEnabled = false
