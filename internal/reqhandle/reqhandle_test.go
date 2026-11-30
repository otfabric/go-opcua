// SPDX-License-Identifier: MIT

package reqhandle

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestHandle(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	require.Zero(t, From(ctx))
	require.Equal(t, ctx, Without(ctx))
	require.EqualValues(t, 7, Of(ctx, 7))

	a, b := New(), New()
	require.NotEqual(t, a, b)
	with := With(ctx, a)
	require.Equal(t, a, From(with))
	require.Equal(t, a, Of(with, 7))
	require.Equal(t, b, Of(With(with, b), 7))
	require.Zero(t, From(Without(with)))
	require.EqualValues(t, 7, Of(Without(with), 7))

	// A handle of the application is never one of the secure channel.
	require.NotEqual(t, a, Of(ctx, a))
}
