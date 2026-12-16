// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"sync"
	"sync/atomic"

	"github.com/otfabric/go-opcua/internal/callback"
)

// lazyLane is a lane of the server made when first needed, closed by
// Server.Close and made again after a restart (open).
type lazyLane[T any] struct {
	mu     sync.Mutex
	closed bool
	lane   atomic.Pointer[callback.Lane[T]]
	// dropped counts the drops of the lanes closed before.
	dropped atomic.Uint64
}

// get returns the lane, made with mk if there is none; nil while it is
// closed, or if mk makes none.
func (l *lazyLane[T]) get(mk func() *callback.Lane[T]) *callback.Lane[T] {
	if x := l.lane.Load(); x != nil {
		return x
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if x := l.lane.Load(); x != nil || l.closed {
		return x
	}
	x := mk()
	if x != nil {
		l.lane.Store(x)
	}
	return x
}

// open lets get make a lane again, after close.
func (l *lazyLane[T]) open() {
	l.mu.Lock()
	l.closed = false
	l.mu.Unlock()
}

// close closes the lane, waiting at most callback.DefaultShutdownBound.
func (l *lazyLane[T]) close() {
	l.mu.Lock()
	l.closed = true
	x := l.lane.Swap(nil)
	l.mu.Unlock()
	if x != nil {
		_ = x.Close(context.Background())
		l.dropped.Add(x.Dropped())
	}
}

// droppedCount is the number of items the lanes dropped.
func (l *lazyLane[T]) droppedCount() uint64 {
	n := l.dropped.Load()
	if x := l.lane.Load(); x != nil {
		n += x.Dropped()
	}
	return n
}
