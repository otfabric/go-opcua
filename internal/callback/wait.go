// SPDX-License-Identifier: MIT

package callback

import (
	"sync"
	"time"
)

// WaitBounded waits for wg for at most bound (DefaultShutdownBound when not
// positive) and reports whether wg was done. The goroutines that are still
// running end on their own; nothing waits for them.
func WaitBounded(wg *sync.WaitGroup, bound time.Duration) bool {
	if bound <= 0 {
		bound = DefaultShutdownBound
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	t := time.NewTimer(bound)
	defer t.Stop()
	select {
	case <-done:
		return true
	case <-t.C:
		return false
	}
}
