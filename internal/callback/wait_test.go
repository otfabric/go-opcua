// SPDX-License-Identifier: MIT

package callback

import (
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestWaitBounded(t *testing.T) {
	var wg sync.WaitGroup
	require.True(t, WaitBounded(&wg, 0))
	wg.Add(1)
	release := make(chan struct{})
	go func() { <-release; wg.Done() }()
	require.False(t, WaitBounded(&wg, 10*time.Millisecond))
	close(release)
	require.True(t, WaitBounded(&wg, time.Minute))
}
