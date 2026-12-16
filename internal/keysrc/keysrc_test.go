// SPDX-License-Identifier: MIT

package keysrc

import (
	"testing"

	"github.com/stretchr/testify/require"
)

type lib struct{ native bool }

type app struct{ *lib }

func TestNative(t *testing.T) {
	Register(func(l *lib) bool { return l.native })
	require.True(t, Native(nil))
	require.True(t, Native(&lib{native: true}))
	require.False(t, Native(&lib{}))
	require.False(t, Native(app{&lib{native: true}}), "embedding is the application's")
}
